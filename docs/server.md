# powersnitch_server

`src/server/`: a BApplication (`application/x-vnd.PowerSnitch-server`) that
connects the kernel's connection policy (`network/policy`) to the core's
engine. Built on
Haiku/Renku with `make` (with `build/pscli`, a command-line client).

- **KernelFilter** attaches a port with `NET_POLICY_ATTACH` and reads it on
  a thread of its own: questions go to `Engine::Decide`, which answers at
  once from the rules (`NET_POLICY_VERDICTS`) or holds them for the alert
  window; DNS answers go to `DnsQuerySent` / `DnsAnswerReceived` (see
  kernel-hook.md).
- **The program behind a request** is the team's `B_APP_IMAGE` path
  (looked up for each request: exec() keeps the team but runs another program).
- **Rule changes** flush the kernel's kept verdicts and cut live
  connections that the new rules deny and the old ones didn't
  (`_kern_get_next_socket_stat` lists them with their owner; accepted sockets
  are recognised by a listening socket on the same port).
- **DNS servers** come from the system's `network/resolv.conf` (re-read when
  it changes or a program asks an unknown server); own addresses from
  BNetworkRoster.
- **Networks for profiles:** each interface with a default route; Wi-Fi by
  its SSID, wired networks by the gateway's hardware address from the ARP
  cache (`mac:…`; until the ARP entry is there, `gw:<address>`, counted as
  not yet identified). The watcher logic is SnitchBox's: 5 s (90 s for
  unidentified) before a network counts, 60 s grace for the place.
- **Blocklists** are downloaded with `/boot/system/bin/curl` (load_image,
  daily when auto-update is on). The server starts curl itself, so curl's
  team is allowed without asking; nothing else is exempt.
- **Configuration** lives in `~/config/settings/PowerSnitch/` (config.json,
  blocklists/). Messages go to the system log (`/var/log/syslog`).
- **Clients** talk over BMessages (`src/common/Protocol.h`, JSON payloads from
  `core/Wire.h`): state, history, answering alerts, rules, settings, profile,
  .lsrules import/export, blocklists. Subscribers get alerts, rule and
  history changes pushed. With an alert and no subscriber, the server starts
  the PowerSnitch app.
- **Quitting** detaches from the policy: what is held goes through, and
  nothing is filtered until the server runs again (as with SnitchBox).
  Killed, the kernel lets outgoing connections through and refuses incoming
  ones until the server is back.

## Tests

`tests/server-test.sh` (56 checks) drives the server in the test VM with
pscli and real programs, on a kernel with `network/policy` version 2:

- an alert that names the host from DNS, curl held until it's answered, the
  domain rule kept and used
- deny once, and a retry within 30 s denied without a new alert
- a deny rule cutting a live TCP connection (logged)
- rules for TCP and UDP to the host, allowing and denying; a deny rule
  cutting a live connection to the host (EOF)
- an incoming connection asked about, accepted on the peer's next SYN once
  allowed
- silent modes, filter off
- blocklists: imported (.lsrules) beating "allow curl", named in the
  Monitor; downloaded from a real URL (3558 entries) by the server's own curl
- the network identified by the gateway's MAC and kept as the place
- rules and blocklists surviving a restart
- quitting: detached, nothing filtered; killed: outgoing allowed, incoming
  refused

## Package and start at boot

`sh packaging/build-hpkg.sh` (on Renku) builds
`powersnitch-<version>-<revision>-<arch>.hpkg`: `apps/PowerSnitch` (with a
Deskbar entry and `bin/powersnitch`), `servers/powersnitch_server`,
`bin/pscli`, docs, and `data/user_launch/powersnitch`, a launch_daemon job
that starts the server with the desktop and again if it ends. The skill's
static checks pass (8/8). Installed in the test VM and rebooted: the server
came up by itself early in the session (team 122) with the filter active.
Killed with `kill -9`, it was started again by launch_daemon within seconds
(team 123 → 484), and the open PowerSnitch app subscribed to the new one by
itself (it watches the roster for the server starting and quitting). An
alert nobody answers closes 60 s after the program last tried; the Monitor
then shows "No answer in time - denied".

Worth knowing: right after installing, nothing has a rule yet, so the first
incoming SSH login waits for an answer in the alert window (it did in the
test, and was allowed there).

Not yet: the network profile switch exercised with a second network, IPv6
traffic (the VM has no IPv6 link).
