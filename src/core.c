/*
 * Copyright (C) 2023 NaLan ZeYu <nalanzeyu@gmail.com>
 * Modified by the nsproxy-flow project on 2026-12-12 and 2026-12-13:
 * isolate SOCKS5 UDP flows, retain pending datagrams and account for drops.
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 2 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License along
 * with this program; if not, write to the Free Software Foundation, Inc.,
 * 51 Franklin Street, Fifth Floor, Boston, MA 02110-1301 USA.
 */
#include "core.h"

#include <inttypes.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <sys/timerfd.h>
#include <sys/types.h>
#include <sys/uio.h>
#include <time.h>

#include "lwip/init.h"
#include "lwip/ip.h"
#include "lwip/ip4_frag.h"
#include "lwip/ip6_addr.h"
#include "lwip/ip6_frag.h"
#include "lwip/nd6.h"
#include "lwip/netif.h"
#include "lwip/priv/tcp_priv.h"
#include "lwip/tcp.h"
#include "lwip/udp.h"

#include "direct.h"
#include "http.h"
#include "socks.h"
#include "tcpdns.h"

/* Cumulative UDP diagnostics across all flows owned by this core. */
struct udpstats {
    /* application -> proxy (TUN input) */
    uint64_t app_rx_pkts;
    uint64_t app_rx_bytes;
    uint64_t app_q_drops;   /* newest datagram discarded on overflow */
    uint64_t app_q_discard; /* unsent datagrams on flow teardown */
    uint64_t app_q_depth_max;

    /* application -> proxy (socket output) */
    uint64_t proxy_tx_pkts;
    uint64_t proxy_tx_bytes;
    uint64_t proxy_tx_eagain; /* send attempts that hit EAGAIN, kept */
    uint64_t proxy_tx_err;
    uint64_t proxy_tx_drop; /* individual send failures, flow kept */

    /* proxy -> application */
    struct udp_rx_stats rx;
    uint64_t proxy_rx_pkts;
    uint64_t proxy_rx_bytes;
    uint64_t lwip_tx_pkts;
    uint64_t lwip_tx_bytes;
    uint64_t lwip_tx_drops; /* udp_send returned an error */

    /* TUN output */
    uint64_t tun_tx_drops;

    /* payload size histogram: <128, <256, <512, <1024, <1400, rest */
    uint64_t size_hist[6];
};

static void udpstats_received(struct udpstats *st, size_t len)
{
    static const unsigned limits[] = { 128, 256, 512, 1024, 1400 };
    size_t bucket = 0;

    static_assert(arraysizeof(st->size_hist) == arraysizeof(limits) + 1,
                  "missing UDP histogram bucket");
    while (bucket < arraysizeof(limits) && len >= limits[bucket])
        bucket++;
    st->size_hist[bucket]++;
    st->app_rx_pkts++;
    st->app_rx_bytes += len;
}

/* forward between a TCP 4-tuple and a proxy connection */
struct tcp_forward {
    struct corectx *core;
    struct tcp_forward *prev;
    struct tcp_forward *next;
    struct proxy *proxy;
    struct tcp_pcb *pcb; /* async lifecycle, may NULL if proxyeof && lwipeof */
    struct pbuf *sndq; /* explicit TX RX queues require by lwIP */
    struct pbuf *rcvq;
    int gc;
    uint8_t proxyeof;
    uint8_t lwipeof;
};

/* Owns pending datagrams until sent, dropped or the flow is destroyed. */
struct udp_queue {
    struct pbuf **packets;
    unsigned count;
    unsigned capacity;
    uint8_t enobufs_retry; /* head already deferred once for ENOBUFS */
};

/* forward between a UDP 4-tuple and a proxy connection */
struct udp_forward {
    struct corectx *core;
    struct udp_forward *prev;
    struct udp_forward *next;
    struct proxy *proxy;
    struct udp_pcb *pcb;
    struct udp_queue queue;
    /* A SOCKS5 relay may remember just one client endpoint per association.
       Keep the control connection paired with this flow's UDP socket. */
    struct proxy *assoc;
    uint8_t retry_exp;
    uint8_t retry_ticks;
    /* actual destination of this flow, which is not always pcb->local_ip:
       redirected UDP DNS is DNAT'ed to the configured resolver */
    char dst_ip[IP_MAXLEN + 1];
    uint16_t dst_port;
    int gc;
};

/* only one context during the whole lifecycle of a process */
struct corectx {
    struct netif tunif;

    struct loopctx *loop;

    int tunfd;
    struct epcb_ops tunepcb;

    int timerfd;
    uint64_t timerepoch;
    struct epcb_ops timerepcb;

    /* tracking all living forward instances */
    struct tcp_forward *tcplst;
    struct udp_forward *udplst;

    /* UDP diagnostics, see struct udpstats */
    struct udpstats udpstats;
    uint8_t udp_sending; /* tun_output is synchronous within udp_send */
};

static int is_gateway(const struct netif *netif, const ip_addr_t *addr)
{
    return ip_addr_cmp(addr, netif_ip_addr4(netif))
           || ip_addr_cmp(addr, netif_ip_addr6(netif, 0));
}

/* read packets from TUN, push to lwIP stack */
static void tun_input(struct corectx *core)
{
    struct netif *tunif = &core->tunif;
    struct pbuf *p = NULL;
    size_t budget = 250; /* avoid starve, defaults to half of TUN queue size */

    for (; budget > 0; budget--) {
        ssize_t nread;

        if ((p = pbuf_alloc(PBUF_RAW, NSPROXY_MTU, PBUF_RAM)) == NULL)
            oom();

        nread = read(core->tunfd, p->payload, p->len);
        if (nread == -1 && errno == EAGAIN) {
            break;
        } else if (nread == -1) {
            logwarn("tun_input: read tunfd failed: %s", strerror(errno));
            break;
        }

        loginfo("tun_input: read %zd bytes from TUN", nread);

        /* shrink, set p->tot_len = nread */
        pbuf_realloc(p, nread);

        if (tunif->input(p, tunif) != ERR_OK) {
            LWIP_DEBUGF(NETIF_DEBUG, ("tun_input: netif input error\n"));
            break;
        }

        p = NULL; /* ownship was moved to tunif */
    }

    if (p)
        pbuf_free(p);
}

/* write packet to TUN */
static err_t tun_output(struct corectx *core, struct pbuf *p)
{
    struct iovec iov[32];
    size_t clen;
    ssize_t nwrite;
    static_assert(arraysizeof(iov) <= UIO_MAXIOV, "???");

    if (p->tot_len > NSPROXY_MTU) {
        if (core->udp_sending)
            core->udpstats.tun_tx_drops++;
        LWIP_DEBUGF(NETIF_DEBUG, ("tun_output: packet too large\n"));
        return ERR_IF;
    }

    clen = pbuf_clen(p);

    /* perfer to use zero-copy scatter-gather IO */
    if (clen <= arraysizeof(iov)) {
        size_t i;
        struct pbuf *seg;

        /* iov := segments in pbuf chain */
        for (seg = p, i = 0; i < clen; i++) {
            iov[i].iov_base = seg->payload;
            iov[i].iov_len = seg->len;
            seg = seg->next;
        }

        nwrite = writev(core->tunfd, iov, clen);
    } else {
        char *heapbuff = malloc(NSPROXY_MTU);

        if (heapbuff == NULL)
            oom();

        pbuf_copy_partial(p, heapbuff, p->tot_len, 0);
        nwrite = write(core->tunfd, heapbuff, p->tot_len);

        free(heapbuff);
    }

    if (core->udp_sending && nwrite != p->tot_len)
        core->udpstats.tun_tx_drops++;

    if (nwrite == -1 && errno == EAGAIN) {
        /* ERR_OK is same as frame dropped at link-layer. This is fine since TUN
           almost never returns EAGAIN with default settings */
        logwarn("tun_output: tunfd EAGAIN");
        return ERR_OK;
    } else if (nwrite == -1) {
        logwarn("tun_output: writev tunfd failed: %s", strerror(errno));
        return ERR_IF;
    } else if (nwrite != p->tot_len) {
        /* should not happen, we have checked p->tot_len <= MTU */
        LWIP_DEBUGF(NETIF_DEBUG, ("tun_output: partial write\n"));
        return ERR_IF;
    }

    loginfo("tun_output: wrote %zd bytes to TUN", nwrite);

    return ERR_OK;
}

static err_t tunip4_output(struct netif *netif, struct pbuf *p,
                           const ip4_addr_t *ipaddr)
{
    struct corectx *core = netif->state;
    return tun_output(core, p);
}

static err_t tunip6_output(struct netif *netif, struct pbuf *p,
                           const ip6_addr_t *ipaddr)
{
    struct corectx *core = netif->state;
    return tun_output(core, p);
}

static err_t tunlink_output(struct netif *tunif, struct pbuf *packet)
{
    logwarn("tunlink_output: netif->linkoutput called unexpectedly, drop.");
    return ERR_IF;
}

static err_t tunif_init(struct netif *netif)
{
    netif->name[0] = 't';
    netif->name[1] = 'u';

    netif->output = tunip4_output;
    netif->output_ip6 = tunip6_output;
    netif->linkoutput = tunlink_output;
    netif->mtu = NSPROXY_MTU;

    return ERR_OK;
}

static void core_tunfd_epcb_events(struct epcb_ops *epcb, unsigned int events)
{
    struct corectx *core = container_of(epcb, struct corectx, tunepcb);
    tun_input(core);
}

/* Take ownership of p, including when a full FIFO rejects the new arrival. */
static void udp_queue_push(struct udp_forward *fwd, struct pbuf *p)
{
    struct udp_queue *q = &fwd->queue;
    struct udpstats *st = &fwd->core->udpstats;

    udpstats_received(st, p->tot_len);
    if (q->count == NSPROXY_UDP_QUEUE_MAX) {
        st->app_q_drops++;
        pbuf_free(p);
        return;
    }

    if (q->count == q->capacity) {
        unsigned capacity = q->capacity ? q->capacity * 2 : 16;
        struct pbuf **packets;

        if (capacity > NSPROXY_UDP_QUEUE_MAX)
            capacity = NSPROXY_UDP_QUEUE_MAX;
        packets = realloc(q->packets, capacity * sizeof(*packets));
        if (!packets)
            oom();
        q->packets = packets;
        q->capacity = capacity;
    }

    /* With MEM_LIBC_MALLOC, even a short packet can pin a full TUN buffer.
       Compact only packets known to wait, not the immediate-send path. */
    if ((!fwd->proxy || q->count) && p->tot_len < NSPROXY_MTU) {
        struct pbuf *compact = pbuf_clone(PBUF_RAW, PBUF_RAM, p);
        if (compact) {
            pbuf_free(p);
            p = compact;
        }
    }
    q->packets[q->count++] = p;
    if (q->count > st->app_q_depth_max)
        st->app_q_depth_max = q->count;
}

static void udp_queue_consume(struct udp_queue *q, unsigned count)
{
    for (unsigned i = 0; i < count; i++)
        pbuf_free(q->packets[i]);
    q->count -= count;
    if (count && q->count)
        memmove(q->packets, q->packets + count, q->count * sizeof(*q->packets));
}

static void udp_refresh_timeout(struct udp_forward *fwd)
{
    fwd->gc = fwd->pcb->local_port == 53 ? NSPROXY_DNS_IDLE_TIMEOUT
                                         : NSPROXY_UDP_IDLE_TIMEOUT;
}

/* Create a new udp_forward instance and add to list */
static struct udp_forward *udp_forward_create(struct corectx *core,
                                              struct udp_pcb *pcb)
{
    struct udp_forward *fwd = calloc(1, sizeof(*fwd));
    if (fwd == NULL)
        oom();

    fwd->core = core;
    fwd->pcb = pcb;
    udp_refresh_timeout(fwd);

    /* add to head */
    fwd->next = core->udplst;
    if (core->udplst != NULL) {
        core->udplst->prev = fwd;
    }
    core->udplst = fwd;

    return fwd;
}

static void udp_forward_disconnect(struct udp_forward *fwd)
{
    if (fwd->proxy)
        proxy_put(fwd->proxy);
    if (fwd->assoc)
        proxy_put(fwd->assoc);
    fwd->proxy = NULL;
    fwd->assoc = NULL;
}

/* Destroy a udp_forward instance and remove from list */
static void udp_forward_destroy(struct udp_forward *fwd)
{
    struct corectx *core = fwd->core;

    /* remove from linked-list */
    if (fwd->prev != NULL) {
        fwd->prev->next = fwd->next;
    } else {
        core->udplst = fwd->next;
    }
    if (fwd->next != NULL) {
        fwd->next->prev = fwd->prev;
    }

    core->udpstats.app_q_discard += fwd->queue.count;
    udp_queue_consume(&fwd->queue, fwd->queue.count);
    free(fwd->queue.packets);

    udp_recv(fwd->pcb, NULL, NULL);
    udp_remove(fwd->pcb);
    udp_forward_disconnect(fwd);
    free(fwd);
}

/* Drain replies to the application. ERR_ABRT frees fwd. */
static err_t udp_proxy_input(struct udp_forward *fwd)
{
    struct proxy *proxy = fwd->proxy;
    struct udpstats *st = &fwd->core->udpstats;
    char *buffer;
    err_t ret;

    udp_refresh_timeout(fwd);

    if ((buffer = malloc(UDP_PACKET_MAXLEN)) == NULL)
        oom();

    for (;;) {
        struct pbuf *p;
        err_t err;
        ssize_t nread = proxy_recv(proxy, buffer, UDP_PACKET_MAXLEN);

        if (nread == -EAGAIN) {
            proxy_evctl(proxy, EPOLLIN, EVSET);
            ret = ERR_OK;
            break;
        } else if (nread < 0) {
            logwarn("udp_proxy_input: proxy err: %s", strerror(-nread));
            udp_forward_destroy(fwd);
            ret = ERR_ABRT;
            break;
        }

        p = pbuf_alloc_reference(buffer, nread, PBUF_REF);
        if (!p)
            oom();
        st->proxy_rx_pkts++;
        st->proxy_rx_bytes += nread;

        fwd->core->udp_sending = 1;
        err = udp_send(fwd->pcb, p);
        fwd->core->udp_sending = 0;
        /* PBUF_REF lets us reuse the payload buffer after udp_send(). */
        pbuf_free(p);
        if (err == ERR_OK) {
            st->lwip_tx_pkts++;
            st->lwip_tx_bytes += nread;
        } else {
            st->lwip_tx_drops++;
            if (err == ERR_MEM)
                continue; /* transient lwIP buffer pressure */
            logwarn("udp_proxy_input: udp_send() failed, destroy fwd");
            udp_forward_destroy(fwd);
            ret = ERR_ABRT;
            break;
        }
    }

    free(buffer);

    return ret;
}

/* proxy_send needs contiguous data. Reuse one large scratch buffer per flush. */
static ssize_t udp_send_packet(struct proxy *proxy, struct pbuf *p, char **scratch)
{
    char small[2048];
    char *data = small;

    if (p->len == p->tot_len)
        return proxy_send(proxy, p->payload, p->tot_len);

    if (p->tot_len > sizeof(small)) {
        if (!*scratch && (*scratch = malloc(UDP_PACKET_MAXLEN)) == NULL)
            oom();
        data = *scratch;
    }
    pbuf_copy_partial(p, data, p->tot_len, 0);
    return proxy_send(proxy, data, p->tot_len);
}

/* Consume only the sent or individually dropped prefix. ERR_ABRT frees fwd. */
static err_t udp_proxy_output(struct udp_forward *fwd)
{
    struct udp_queue *q = &fwd->queue;
    struct udpstats *st = &fwd->core->udpstats;
    char *scratch = NULL;
    unsigned i;
    int fatal = 0;

    udp_refresh_timeout(fwd);
    for (i = 0; i < q->count; i++) {
        ssize_t nsent = udp_send_packet(fwd->proxy, q->packets[i], &scratch);
        if (nsent >= 0) {
            st->proxy_tx_pkts++;
            st->proxy_tx_bytes += nsent;
        } else if (nsent == -EAGAIN) {
            st->proxy_tx_eagain++;
            break;
        } else {
            st->proxy_tx_err++;
            /* ENOBUFS can occur on a writable socket. Retry only once. */
            if (nsent == -ENOBUFS && !q->enobufs_retry) {
                q->enobufs_retry = 1;
                break;
            }
            if (nsent != -ENOBUFS && nsent != -EMSGSIZE) {
                logwarn("udp_proxy_output: proxy err: %s", strerror(-nsent));
                fatal = 1;
                break;
            }
            st->proxy_tx_drop++;
        }
        q->enobufs_retry = 0;
    }

    free(scratch);
    udp_queue_consume(q, i);
    /* A pending queue relies on EPOLLOUT even if the client goes silent. */
    if (fatal
        || proxy_evctl(fwd->proxy, EPOLLOUT, q->count ? EVSET : EVCLR) < 0) {
        udp_forward_destroy(fwd);
        return ERR_ABRT;
    }
    return ERR_OK;
}

static void udp_assoc_start(struct udp_forward *fwd);

/* Only an empty -> nonempty transition needs to start work. A backlog
   already waits for EPOLLOUT, an association handshake or a retry tick. */
static void udp_lwip_received(void *arg, struct udp_pcb *pcb, struct pbuf *p,
                              const ip_addr_t *addr, u16_t port)
{
    struct udp_forward *fwd = arg;

    if (!p) { /* should not happen */
        udp_forward_destroy(fwd);
        return;
    }

    udp_queue_push(fwd, p);
    if (fwd->queue.count != 1)
        return;
    if (fwd->proxy) {
        udp_proxy_output(fwd);
    } else {
        udp_refresh_timeout(fwd);
        if (!fwd->assoc && !fwd->retry_ticks)
            udp_assoc_start(fwd);
    }
}

/* Either I/O callback can destroy the flow. */
static void udp_proxy_io_event(void *userp, unsigned int events)
{
    struct udp_forward *fwd = userp;

    if ((events & EPOLLIN) && udp_proxy_input(fwd) != ERR_OK)
        return;
    if ((events & EPOLLOUT) && udp_proxy_output(fwd) != ERR_OK)
        return;
    if (events & EPOLLERR)
        udp_forward_destroy(fwd);
}

/* Resolve the destination once, before the first datagram arrives. */
err_t core_udp_new(struct udp_pcb *pcb)
{
    struct corectx *core = ip_current_netif()->state;
    struct nspconf *conf = current_nspconf();
    int proxytype = conf->proxytype;
    struct udp_forward *fwd;
    char local_ip[IPADDR_STRLEN_MAX + 1];
    char remote_ip[IPADDR_STRLEN_MAX + 1];
    char *ip;
    uint16_t port;

    ipaddr_ntoa_r(&pcb->local_ip, local_ip, sizeof(local_ip));
    ipaddr_ntoa_r(&pcb->remote_ip, remote_ip, sizeof(remote_ip));

    loginfo("core_udp_new: new struct udp_pcb: %s:%u <- %s:%u", local_ip,
            (unsigned)pcb->local_port, remote_ip, (unsigned)pcb->remote_port);

    ip = local_ip;
    port = pcb->local_port;

    fwd = udp_forward_create(core, pcb);
    udp_recv(pcb, udp_lwip_received, fwd);

    if (is_gateway(&core->tunif, &pcb->local_ip)) {
        if (port == 53 && conf->dnstype != DNS_REDIR_OFF) {
            if (conf->dnstype == DNS_REDIR_TCP) {
                fwd->proxy = tcpdns_create(core->loop, &udp_proxy_io_event, fwd);
                goto end;
            }
            assert(conf->dnstype == DNS_REDIR_UDP);
            ip = conf->dnssrv;
            port = conf->dnsport;
        } else {
            /* forward gateway to host namespace */
            ip = IP_IS_V4(&pcb->local_ip) ? "127.0.0.1" : "::1";
            proxytype = PROXY_DIRECT;
        }
    }

    if (proxytype == PROXY_SOCKS5) {
        /* Start UDP ASSOCIATE on the first accepted packet. Remember the
           actual destination, including DNAT of redirected UDP DNS. */
        snprintf(fwd->dst_ip, sizeof(fwd->dst_ip), "%s", ip);
        fwd->dst_port = port;
        return ERR_OK;
    } else if (proxytype == PROXY_DIRECT) {
        fwd->proxy = direct_udp_create(core->loop, &udp_proxy_io_event, fwd, ip,
                                       port, &core->udpstats.rx);
    }

end:
    if (fwd->proxy)
        return ERR_OK;
    udp_forward_destroy(fwd);
    return ERR_ABRT; /* ask lwIP to send ICMP unreachable */
}

/* SOCKS5 control connection for one UDP 4-tuple. */
static void udp_assoc_io_event(void *userp, unsigned int events)
{
    struct udp_forward *fwd = userp;

    if (events & (EPOLLIN | EPOLLERR | EPOLLHUP)) {
        /* Never keep sending to a stale relay port. Retain the queue and
           reconnect only this flow, with capped exponential backoff. */
        udp_forward_disconnect(fwd);
        /* The next timer tick can be immediate. Wait 1..32 full seconds. */
        fwd->retry_ticks = (1 << fwd->retry_exp) + 1;
        if (fwd->retry_exp < 5)
            fwd->retry_exp++;
        loglv1("SOCKS5 UDP association lost (events=0x%x), retry after %u ticks",
               events, (unsigned)fwd->retry_ticks);
        return;
    }

    /* First writable notification after the handshake. Keep monitoring
       the control connection for EOF for the lifetime of the relay. */
    if (proxy_evctl(fwd->assoc, EPOLLOUT, EVCLR) < 0) {
        udp_forward_destroy(fwd);
        return;
    }
    fwd->retry_exp = 0;
    fwd->proxy = socks_udp_create(fwd->core->loop, &udp_proxy_io_event, fwd,
                                  fwd->dst_ip, fwd->dst_port, fwd->assoc,
                                  &fwd->core->udpstats.rx);
    if (!fwd->proxy) {
        udp_forward_destroy(fwd);
        return;
    }
    udp_proxy_output(fwd);
}

static void udp_assoc_start(struct udp_forward *fwd)
{
    fwd->assoc = socks_assoc_create(fwd->core->loop, &udp_assoc_io_event, fwd);
    if (!fwd->assoc)
        udp_forward_destroy(fwd);
}

/* Create a new tcp_forward instance and add to list */
static struct tcp_forward *tcp_forward_create(struct corectx *core)
{
    struct tcp_forward *fwd = calloc(1, sizeof(*fwd));
    if (fwd == NULL)
        oom();

    fwd->core = core;
    fwd->gc = NSPROXY_TCP_IDLE_TIMEOUT;

    /* add to head */
    fwd->next = core->tcplst;
    if (core->tcplst != NULL) {
        core->tcplst->prev = fwd;
    }
    core->tcplst = fwd;

    return fwd;
}

/* Destroy a tcp_forward instance and remove from list.
   If fwd->proxy or fwd->pcb present still, send a RST and force close  */
static void tcp_forward_destroy(struct tcp_forward *fwd)
{
    struct corectx *core = fwd->core;

    /* remove from linked-list */
    if (fwd->prev != NULL)
        fwd->prev->next = fwd->next;
    else
        core->tcplst = fwd->next;
    if (fwd->next != NULL)
        fwd->next->prev = fwd->prev;

    if (fwd->pcb) {
        tcp_err(fwd->pcb, NULL); /* tcp_abort() may call pcb->errf, cause UAF */
        tcp_abort(fwd->pcb);
    }

    if (fwd->proxy) {
        proxy_shutdown(fwd->proxy, SHUT_RDWR, 1); /* force RST */
        proxy_put(fwd->proxy);
    }

    if (fwd->sndq)
        pbuf_free(fwd->sndq);
    if (fwd->rcvq)
        pbuf_free(fwd->rcvq);

    free(fwd);
}

/* Try to gracefully close proxy and pcb, then free fwd, return ERR_CLSD.
   If either of them fails to close, turn to force destroy, return ERR_ABRT */
static err_t tcp_forward_close(struct tcp_forward *fwd)
{
    /* xmit not finish, gracefully close is not possible */
    if (!fwd->proxyeof || !fwd->lwipeof || fwd->sndq || fwd->rcvq)
        goto failed_abort;

    if (fwd->pcb) {
        tcp_arg(fwd->pcb, NULL);
        if (tcp_close(fwd->pcb) != ERR_OK)
            goto failed_abort;
        fwd->pcb = NULL;
    }

    proxy_put(fwd->proxy);
    fwd->proxy = NULL;

    tcp_forward_destroy(fwd);

    loginfo("tcp_forward_close: gracefully closed");
    return ERR_CLSD;

failed_abort:
    tcp_forward_destroy(fwd);
    return ERR_ABRT;
}

/* Try to recv data from proxy server and send to application
   May called from lwip context if
   - data are ack'ed by lwip
   May called from epoll context if
   - data are received from proxy server, in socket buffer
   - EOF is received from proxy server
   If return value is not ERR_OK, fwd was free'ed, caller should not continue */
static err_t tcp_proxy_input(struct tcp_forward *fwd)
{
    struct tcp_pcb *pcb = fwd->pcb;
    struct proxy *proxy = fwd->proxy;
    struct pbuf *p;

    fwd->gc = NSPROXY_TCP_IDLE_TIMEOUT;

    while (!fwd->proxyeof && tcp_sndbuf(pcb) > tcp_mss(pcb)
           && tcp_sndqueuelen(pcb) <= TCP_SND_QUEUELEN / 2) {
        ssize_t nread;

        if ((p = pbuf_alloc(PBUF_RAW, tcp_mss(pcb), PBUF_RAM)) == NULL)
            oom();

        nread = proxy_recv(proxy, p->payload, p->len);
        if (nread == -EAGAIN) {
            proxy_evctl(proxy, EPOLLIN, EVSET);
            pbuf_free(p);
            return ERR_OK;
        } else if (nread < 0) {
            if (-nread == ECONNRESET || -nread == EPIPE)
                loginfo("tcp_proxy_input: proxy side RST");
            else
                logwarn("tcp_proxy_input: proxy err: %s", strerror(-nread));
            goto failed_after_pbuf_alloc;
        } else if (nread == 0) {
            loginfo("tcp_proxy_input: received EOF from proxy");
            fwd->proxyeof = 1;
            pbuf_free(p);
            break;
        } else {
            pbuf_realloc(p, nread); /* set to actual length */

            /* send and leave data stay in sndq, free after ACK */
            if (tcp_write(pcb, p->payload, nread, 0) != ERR_OK) {
                logwarn("tcp_proxy_input: tcp_write() failed");
                goto failed_after_pbuf_alloc;
            }
            if (fwd->sndq == NULL)
                fwd->sndq = p;
            else
                pbuf_cat(fwd->sndq, p);

            /* Typically tcp_write() + tcp_output() calling sequence.
               Failures are ignored since tcp_tmr() will auto retry as long as
               data was enqueued by tcp_write() */
            tcp_output(pcb);
        }
    }

    /* no space in sndq available or proxy EOF, stop polling EPOLLIN */
    proxy_evctl(proxy, EPOLLIN, EVCLR);

    /* received EOF from proxy, and all datas has been sent to lwip,
       forward this EOF to lwip now */
    if (fwd->proxyeof && !fwd->sndq) {
        loginfo("tcp_proxy_input: sndq drained, half-closing lwip");
        if (pcb)
            tcp_shutdown(pcb, 0, 1);
        if (fwd->lwipeof && !fwd->rcvq)
            return tcp_forward_close(fwd);
    }

    return ERR_OK;

failed_after_pbuf_alloc:
    pbuf_free(p);
    tcp_forward_destroy(fwd);
    return ERR_ABRT;
}

/* Try to send data to proxy server
   Called from lwip context if
   - data are received from lwip, in fwd->rcvq
   - EOF is received from lwip
   Called from epoll context if:
   - there is some free space available in socket buffer
   If return value is not ERR_OK, fwd was free'ed, caller should not continue
*/
static err_t tcp_proxy_output(struct tcp_forward *fwd)
{
    struct proxy *proxy = fwd->proxy;
    ssize_t nsent;

    fwd->gc = NSPROXY_TCP_IDLE_TIMEOUT;

    while (fwd->rcvq) {
        nsent = proxy_send(proxy, fwd->rcvq->payload, fwd->rcvq->len);
        if (nsent == -EAGAIN) {
            proxy_evctl(proxy, EPOLLOUT, EVSET);
            return ERR_OK;
        } else if (nsent < 0) {
            logwarn("tcp_proxy_output: proxy err: %s", strerror(-nsent));
            tcp_forward_destroy(fwd);
            return ERR_ABRT;
        } else {
            fwd->rcvq = pbuf_free_header(fwd->rcvq, nsent);
            if (fwd->pcb)
                tcp_recved(fwd->pcb, nsent);
        }
    }

    /* rcvq drained */
    proxy_evctl(proxy, EPOLLOUT, EVCLR);

    /* received EOF from lwip, and all datas has been sent to proxy,
       forward this EOF to proxy now */
    if (fwd->lwipeof) {
        loginfo("tcp_proxy_output: rcvq drained, half-closing proxy");
        proxy_shutdown(proxy, SHUT_WR, 0);
        if (fwd->proxyeof && !fwd->sndq)
            return tcp_forward_close(fwd);
    }

    return ERR_OK;
}

/* called by lwip when application acked data,
   this function free sending queue, and ask more data from proxy server
*/
static err_t tcp_lwip_sent(void *arg, struct tcp_pcb *pcb, u16_t len)
{
    struct tcp_forward *fwd = arg;

    /* remove ack'ed data from send queue */
    fwd->sndq = pbuf_free_header(fwd->sndq, len);

    /* Ask proxy server for more data, if we have space in queue.
       Turn ERR_CLSD to ERR_OK, which is lwIP required. */
    if (tcp_sndbuf(pcb) >= TCPWND16(TCP_SND_BUF / 2))
        if (tcp_sndqueuelen(pcb) <= TCP_SND_QUEUELEN / 2)
            return tcp_proxy_input(fwd) == ERR_ABRT ? ERR_ABRT : ERR_OK;

    return ERR_OK;
}

/* called by lwip when data has received from application,
   this function push the these data to receive queue
*/
static err_t tcp_lwip_received(void *arg, struct tcp_pcb *pcb, struct pbuf *p,
                               err_t err)
{
    struct tcp_forward *fwd = arg;

    if (p) {
        /* here's some data need enqueue, rcvq should not full */
        if (fwd->rcvq)
            pbuf_cat(fwd->rcvq, p);
        else
            fwd->rcvq = p;
    } else {
        loginfo("tcp_lwip_received: received EOF from lwip");
        fwd->lwipeof = 1;
    }

    if (!err)
        tcp_ack_now(pcb); /* lwIP delayed ACK (up to 250ms) is slow for TUN */

    /* turn ERR_CLSD to ERR_OK, which is lwIP required */
    return tcp_proxy_output(fwd) == ERR_ABRT ? ERR_ABRT : ERR_OK;
}

/* called by lwip when TCP connection has been destroyed,
   just destroy tcp_forward but remember that PCB has been gone
*/
static void tcp_lwip_err(void *arg, err_t err)
{
    struct tcp_forward *fwd = arg;

    if (err == ERR_RST || err == ERR_CLSD)
        loginfo("tcp_lwip_err: lwip side %s", err == ERR_RST ? "RST" : "CLSD");
    else
        logwarn("tcp_lwip_err: lwip error: %d", err);

    if (fwd) {
        fwd->pcb = NULL;
        if (err != ERR_CLSD)
            tcp_forward_destroy(fwd);
    }
}

/* handle events occured in connection connected to proxy server */
static void tcp_proxy_io_event(void *userp, unsigned int events)
{
    struct tcp_forward *fwd = userp;
    err_t err = ERR_OK;

    /* There's may some confuse that we don't care EPOLLERR here. We add fd to
       epoll instance iff we are interested in either EPOLLIN or EPOLLOUT, which
       is always return together with EPOLLERR if socket error. (see select(2)).
       That's means socket error will be handled in tcp_proxy_{input|output}
       Ignore EPOLLERR here not only for reduce codes in error path, but also
       avoid data lost if proxy sent DATA+RST */
    if (events & EPOLLERR)
        assert(events & (EPOLLIN | EPOLLOUT)); /* note that fact to you */

    if (!err && (events & EPOLLIN))
        err = tcp_proxy_input(fwd);

    if (!err && (events & EPOLLOUT))
        err = tcp_proxy_output(fwd);

    if (!err && fwd->pcb && !fwd->pcb->proxyestab) {
        /* SYN+ACK is delayed until proxy established, send it now */
        fwd->pcb->proxyestab = 1;
        tcp_output(fwd->pcb);
    }
}

/* called by lwip when a tcp connection is create
   this function create a connection to proxy server and set lwip tcp_*() up
*/
err_t core_tcp_new(struct tcp_pcb *pcb)
{
    struct corectx *core = ip_current_netif()->state;
    struct nspconf *conf = current_nspconf();
    struct tcp_forward *fwd;
    char local_ip[IPADDR_STRLEN_MAX + 1];
    char remote_ip[IPADDR_STRLEN_MAX + 1];
    char *ip;
    uint16_t port;

    ipaddr_ntoa_r(&pcb->local_ip, local_ip, sizeof(local_ip));
    ipaddr_ntoa_r(&pcb->remote_ip, remote_ip, sizeof(remote_ip));

    loginfo("core_tcp_new: new struct tcp_pcb: %s:%u <- %s:%u", local_ip,
            (unsigned)pcb->local_port, remote_ip, (unsigned)pcb->remote_port);

    ip = local_ip;
    port = pcb->local_port;

    fwd = tcp_forward_create(core);
    fwd->pcb = pcb;

    tcp_nagle_disable(pcb);
    tcp_arg(pcb, fwd);
    tcp_sent(pcb, &tcp_lwip_sent);
    tcp_recv(pcb, &tcp_lwip_received);
    tcp_err(pcb, &tcp_lwip_err);

    if (is_gateway(&core->tunif, &pcb->local_ip)) {
        /* forward gateway to host namespace  */
        ip = IP_IS_V4(&pcb->local_ip) ? "127.0.0.1" : "::1";
        fwd->proxy =
            direct_tcp_create(core->loop, &tcp_proxy_io_event, fwd, ip, port);
        goto end;
    }

    if (conf->proxytype == PROXY_SOCKS5) {
        fwd->proxy =
            socks_tcp_create(core->loop, &tcp_proxy_io_event, fwd, ip, port);
    } else if (conf->proxytype == PROXY_HTTP) {
        fwd->proxy =
            http_tcp_create(core->loop, &tcp_proxy_io_event, fwd, ip, port);
    } else {
        fwd->proxy =
            direct_tcp_create(core->loop, &tcp_proxy_io_event, fwd, ip, port);
    }

end:
    if (fwd->proxy == NULL) {
        tcp_forward_destroy(fwd);
        return ERR_ABRT;
    } else {
        return ERR_OK;
    }
}

/* Dump cumulative UDP counters on one line, easy to grep or parse.
   'tag' is "tick" for the periodic dump or "final" for the last one. */
static void udpstats_dump(struct corectx *core, const char *tag)
{
    const struct udpstats *st = &core->udpstats;

    loglv1("[udpstats] %s app-rx=%" PRIu64 "/%" PRIu64 "B q-drop=%" PRIu64
           " q-discard=%" PRIu64
           " q-depth-max=%" PRIu64 " proxy-tx=%" PRIu64 "/%" PRIu64
           "B proxy-tx-eagain=%" PRIu64 " proxy-tx-err=%" PRIu64
           " proxy-tx-drop=%" PRIu64
           " proxy-rx=%" PRIu64 "/%" PRIu64 "B lwip-tx=%" PRIu64 "/%" PRIu64
           "B lwip-tx-drop=%" PRIu64 " tun-drop=%" PRIu64 " kdrop=%" PRIu64
           " udp-bad=%" PRIu64 " sizes=%" PRIu64 "/%" PRIu64 "/%" PRIu64
           "/%" PRIu64 "/%" PRIu64 "/%" PRIu64,
           tag, st->app_rx_pkts, st->app_rx_bytes, st->app_q_drops,
           st->app_q_discard, st->app_q_depth_max, st->proxy_tx_pkts,
           st->proxy_tx_bytes, st->proxy_tx_eagain, st->proxy_tx_err,
           st->proxy_tx_drop, st->proxy_rx_pkts,
           st->proxy_rx_bytes, st->lwip_tx_pkts, st->lwip_tx_bytes,
           st->lwip_tx_drops, st->tun_tx_drops, st->rx.kernel_drops,
           st->rx.malformed, st->size_hist[0], st->size_hist[1],
           st->size_hist[2], st->size_hist[3], st->size_hist[4],
           st->size_hist[5]);
}

/* call every 1s */
static void core_gc_tmr(struct corectx *core)
{
    struct tcp_forward *tcur = core->tcplst;
    struct udp_forward *ucur = core->udplst;

    while (tcur) {
        struct tcp_forward *next = tcur->next;
        if (tcur->gc-- == 0)
            tcp_forward_destroy(tcur);
        tcur = next;
    }

    while (ucur) {
        struct udp_forward *next = ucur->next;
        if (ucur->gc-- == 0)
            udp_forward_destroy(ucur);
        else if (ucur->retry_ticks && --ucur->retry_ticks == 0
                 && ucur->queue.count)
            udp_assoc_start(ucur);
        ucur = next;
    }
}

/* call every 250ms */
static void core_timerfd_epcb_events(struct epcb_ops *epcb, unsigned int events)
{
    struct corectx *core = container_of(epcb, struct corectx, timerepcb);
    uint64_t expired;

    if (read(core->timerfd, &expired, sizeof(expired)) == -1) {
        logwarn("core_timerfd_epcb_events: read timerfd failed: %s",
                strerror(errno));
        return;
    }
    /* no wall clock in submodules, use while-loop to feed all expired ticks */
    while (expired--) {
        if (core->timerepoch % 4 == 0) {
            core_gc_tmr(core);
            ip_reass_tmr();
            ip6_reass_tmr();
            nd6_tmr();
            /* every 5 seconds, only with -vv or higher */
            if (nsproxy_verbose_level__ >= 2 && core->timerepoch % 20 == 0)
                udpstats_dump(core, "tick");
        }
        tcp_tmr();
        core->timerepoch++;
    }
}

int core_init(struct corectx **core, struct loopctx *loop, int tunfd)
{
    struct corectx *p;
    ip4_addr_t tunaddr;
    ip4_addr_t tunnetmask;
    ip4_addr_t tungateway;
    ip6_addr_t tunaddr6;
    struct itimerspec its = { .it_interval.tv_nsec = 250000000,
                              .it_value.tv_nsec = 250000000 };

    if ((p = calloc(1, sizeof(struct corectx))) == NULL)
        oom();

    p->tunfd = tunfd;
    p->loop = loop;

    /* lwip required call to some functions periodically every 250ms */
    if ((p->timerfd = timerfd_create(CLOCK_MONOTONIC,
                                     TFD_NONBLOCK | TFD_CLOEXEC)) == -1) {
        loglv0("core_init: timerfd_create() failed: %s", strerror(errno));
        goto failed_after_malloc;
    }
    if ((timerfd_settime(p->timerfd, 0, &its, NULL)) == -1) {
        loglv0("core_init: timerfd_settime() failed: %s", strerror(errno));
        goto failed_after_timerfd_create;
    }

    /* register tunfd to epoll */
    p->tunepcb.on_epoll_events = &core_tunfd_epcb_events;
    if (loop_epoll_ctl(loop, EPOLL_CTL_ADD, tunfd, EPOLLIN, &p->tunepcb) < 0)
        goto failed_after_timerfd_create;

    /* register timerfd to epoll */
    p->timerepcb.on_epoll_events = &core_timerfd_epcb_events;
    if (loop_epoll_ctl(loop, EPOLL_CTL_ADD, p->timerfd, EPOLLIN,
                       &p->timerepcb) < 0)
        goto failed_after_timerfd_create;

    lwip_init();
    ip4addr_aton(NSPROXY_GATEWAY_IP, &tunaddr);
    ip4addr_aton(NSPROXY_NETMASK, &tunnetmask);
    ip4addr_aton("0.0.0.0", &tungateway);

    netif_add(&p->tunif, &tunaddr, &tunnetmask, &tungateway, p, &tunif_init,
              &ip_input);
    netif_set_default(&p->tunif);
    netif_set_link_up(&p->tunif);
    netif_set_up(&p->tunif);

    if (current_nspconf()->ipv6) {
        ip6addr_aton(NSPROXY_GATEWAY_IPV6, &tunaddr6);
        netif_ip6_addr_set(&p->tunif, 0, &tunaddr6);
        netif_ip6_addr_set_state(&p->tunif, 0, IP6_ADDR_PREFERRED);
    }

    loginfo("core_init: initialized lwIP core forwarding module (corectx)");

    *core = p;
    return 0;

failed_after_timerfd_create:
    close(p->timerfd);
failed_after_malloc:
    free(p);
    return -1;
}

void core_deinit(struct corectx *core)
{
    while (core->tcplst)
        tcp_forward_destroy(core->tcplst);
    while (core->udplst)
        udp_forward_destroy(core->udplst);

    if (core->udpstats.app_rx_pkts || core->udpstats.proxy_rx_pkts
        || core->udpstats.rx.kernel_drops || core->udpstats.rx.malformed)
        udpstats_dump(core, "final");

    netif_remove(&core->tunif);

    if (close(core->timerfd))
        loglv0("core_deinit: timerfd close() failed: %s", strerror(errno));

    free(core);
}
