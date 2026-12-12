/*
 * Copyright (C) 2023 NaLan ZeYu <nalanzeyu@gmail.com>
 * Modified by the nsproxy-flow project on 2026-12-13 for UDP receive counters.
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
#pragma once

#include "proxy.h"
#include "loop.h"

struct proxy *socks_udp_create(struct loopctx *loop, userev_fn_t *userev,
                               void *userp, const char *ip, uint16_t port,
                               struct proxy *assoc, struct udp_rx_stats *stats);

struct proxy *socks_tcp_create(struct loopctx *loop, userev_fn_t *userev,
                               void *userp, const char *ip, uint16_t port);

struct proxy *socks_assoc_create(struct loopctx *loop, userev_fn_t *userev,
                                 void *userp);
