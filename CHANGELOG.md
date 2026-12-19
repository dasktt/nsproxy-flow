# nsproxy-flow changes

Based on [nsproxy v1.1.1](https://github.com/nlzy/nsproxy/tree/v1.1.1) (`702f33c`).

## 1.1.1-flow.1 — unreleased

### DNS redirection

- Keep resolver files available for bind mounts in nested containers
  using private tmpfs mounts instead of temporary files on the host.
- Hide the host's nscd directory when present so libc lookups use
  the configured resolver. `-d off` leaves the host files and socket visible.

### UDP forwarding

- Give each SOCKS5 UDP flow its own control connection. This prevents
  replies to concurrent sockets being sent to the last sender on relays
  that track only one client endpoint per association.
- Reconnect only the affected flow after control connection loss. Preserve
  the destination of redirected UDP DNS queries across reconnection.
- Replace the fixed eight-packet backlog with a FIFO that grows to 256
  packets per flow. Compact small packets that have to wait. Request
  4 MiB send and receive buffers, subject to the host's limits.
- Preserve unsent packets on `EAGAIN`, retry `ENOBUFS` once per packet
  and keep the socket open on individual size or buffer errors.

### Diagnostics and packaging

- Count queue overflows, teardown discards, send failures, kernel drops
  and failed UDP writes to TUN separately.
- Add local forwarding and recovery tests, optional STUN checks and a
  namespace counter monitor. See [tests/README](tests/README).
- Install the `nsproxy-flow` executable and manual alongside upstream
  `nsproxy`. Include the GPL license and lwIP notices in both CMake
  and Nix installations.
