# PowerSnitch kernel hook (Renku network stack)

Haiku has no packet filter. PowerSnitch needs one place in the kernel where a
new connection can be held until a userland daemon decides. This is that hook,
proposed for RenkuOS/Source.

## Where

The socket layer, `src/add-ons/kernel/network/stack/net_socket.cpp`, not the
packet path. Every socket already records the team that opened it
(`net_socket_private::owner`, set in `socket_open()`, inherited by accepted
sockets in `socket_spawn_pending()`), so the verdict is per app with no port
tables or guessing, unlike SnitchBox's WinDivert path on Windows.

| Event | Hook point | Notes |
|---|---|---|
| Outgoing TCP / connected UDP | `socket_connect()`, before `first_info->connect()` | held until the verdict, for non-blocking sockets too |
| Unconnected UDP (`sendto`) | `socket_send()`, after the destination is known | verdict cached on the socket for the last destination, so a DNS client's packet stream asks once |
| Incoming TCP | `socket_accept()`, after `first_info->accept()` | on deny the accepted socket is aborted and accept() continues to the next one; held for non-blocking sockets too |

Loopback (127.0.0.0/8, ::1) and `AF_UNIX` sockets are never asked.

## Protocol with the daemon

Through `ioctl()` on any AF_INET/AF_INET6 socket, handled in
`socket_control()` before the protocol sees it (`headers/private/net/net_filter.h`):

- `NET_FILTER_REGISTER(port_id)`: one server at a time (a second one gets
  `B_BUSY` while the first one's port is alive); the caller's team is the
  server and is never asked about its own sockets. Needs root.
- On an event, the kernel writes a `net_filter_request` to the port:
  `{ id, team, direction, family, protocol, local sockaddr, remote sockaddr }`,
  and waits on a condition variable.
- `NET_FILTER_VERDICT({ id, verdict })` wakes it. A denied call fails with
  `EPERM` (`B_NOT_ALLOWED`).
- `NET_FILTER_FLUSH`: forget the verdicts cached on datagram sockets (after a
  rule change).
- `NET_FILTER_ABORT({ team, remote })`: shut down (`SHUT_RDWR`) established
  sockets a changed rule now denies (SnitchBox does this on Windows). Team -1
  and an empty address match anything, port 0 any port;
  returns the count.

- DNS copies, so the server can name addresses: each allowed datagram sent
  to port 53 (`socket_send()`, after the filter) and each datagram received
  from port 53 (`socket_receive()`, from the `net_buffer`, which carries the
  sender) is written to the port as a `net_filter_dns` message
  (`NET_FILTER_DNS_CODE`: team, local and remote address, payload; queries cut
  to 512 bytes, answers to 4096). Written without waiting: a full port drops
  the copy, never the datagram. Only UDP; DNS over TCP isn't copied.

**Fail-open, like SnitchBox:** when the daemon's port is deleted (it quit or
crashed) the filter unregisters and all waiters are allowed. A per-request
timeout (default 60 s, the alert window's lifetime) denies.

## What the daemon does

`powersnitch_server` (a BApplication, launched by launch_daemon) registers,
answers known connections from the rules core at once, and forwards unknown
ones to the PowerSnitch app's alert window over BMessenger. Rules, `.lsrules`,
blocklists and profiles live in the portable C++ core (`src/core/`, no Haiku
headers, `make test` on the host).

The Network Monitor needs no hook: `get_next_socket_stat()` already returns
each socket's owner team, addresses and protocol on stock Haiku.

## Status (2026-11-25)

Implemented against Renku 9c2804e (the hrev60107+570 test image), saved as
`kernel/renku-net-filter.patch` (`net_filter.h`, `net_filter.cpp`, hooks in
`net_socket.cpp`; 769 lines added). On current main every hunk applies except
the `socket_acquire` forward declaration, which main already has.

- `kernel/build-stack.sh` builds the stack add-on in the guest with jam's
  KernelAddon flags. Installed to
  `/boot/system/non-packaged/add-ons/kernel/network/stack`, it loads instead of
  the packaged one.
- `tools/filtertest.cpp` is a test server (deny by address or app, delay, never
  answer, abort); `tools/nettest.cpp` a connect/sendto/accept/hold client.
- `kernel/test-hook.sh`: 44 end-to-end checks, all passing (`LONG=1` adds the
  60 s timeout): no server = unfiltered; allow/deny for blocking and
  non-blocking TCP, connected and unconnected UDP, incoming accept; deny by app
  (curl); loopback never asked; deny cached per datagram destination; held
  until a delayed verdict; server killed mid-request fails open; timeout
  denies; second server busy; abort cuts a live connection; DNS copies (query
  after its request was allowed, answer with matching id and port, A and AAAA
  names parsed by the core's DnsReader, denied queries not copied, a stalled
  server never holds DNS: 200 queries in under a second). Also a burst of 40
  concurrent connections against a server answering once a second (all
  correct), and no panics or asserts in the syslog.
- IPv6: the filter's decisions and log lines are checked for IPv6
  destinations, but slirp gave the guest no working IPv6 link, so no IPv6
  traffic actually flowed. Retest where the guest has IPv6.
- Not exercised yet: `NET_FILTER_FLUSH`, abort on IPv6, arm64.
