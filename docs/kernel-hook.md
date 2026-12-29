# PowerSnitch and the kernel: network/policy

Haiku has no packet filter. PowerSnitch needs one place in the kernel where a
new connection waits until a userland program decides. On Renku OS that is
the connection policy, `network/policy` (`headers/private/net/net_policy.h`;
a copy is in `src/server/kernel/net_policy.h`). PowerSnitch needs its
**version 2** (RenkuOS/Source pull request #2435, which adds
`NET_POLICY_SHUTDOWN`); the haiku package provides it as the resolvable
`net_policy = 2`.

It replaces PowerSnitch's own kernel hook (RenkuOS/Source pull request #678,
`NET_FILTER_*` ioctls), which is no longer used.

## What the kernel asks

The protocols ask before a connection begins, never per packet of one
already allowed (see the header for the details):

| Event | Asked | While waiting |
|---|---|---|
| Outgoing TCP | before the SYN of `connect()` | the SYN is held back and the connect keeps trying (every 0.25 s at most); a blocking `connect()` waits as for a slow peer |
| Outgoing UDP | for each destination | `send()` waits up to 2 s, then the datagram is dropped as if lost |
| Incoming TCP | when a SYN reaches a listening socket | the SYN is dropped; the peer's retry gets in once answered |
| Incoming UDP | for each datagram not answering one the program sent | dropped |

Loopback is never asked. The program is the team of the socket's caller
(going out) or owner (coming in), so the verdict is per app with no port
tables or guessing, unlike SnitchBox's WinDivert path on Windows.

## Protocol with the server

`powersnitch_server` uses the generic syscall `"network/policy"`
(`_kern_generic_syscall`, root only), in `src/server/KernelFilter.cpp`:

- `NET_POLICY_ATTACH(port_id)` makes it the decider (one at a time:
  `B_BUSY` while another one's port is alive). Questions come to that port
  as `NET_POLICY_QUESTION` messages (`net_policy_question`: serial,
  direction, protocol, team, local and peer address), read on a thread of
  their own and passed to `Engine::Decide`.
- `NET_POLICY_VERDICTS` answers. A verdict is kept by the kernel for the
  program (team), direction, protocol and peer address and port (coming in:
  the local port and the peer's address), for a number of seconds, 0 meaning
  until `NET_POLICY_FLUSH`. PowerSnitch keeps:
  - answers from rules, the mode or the filter switch until the rules
    change (0): every change flushes them;
  - one-time answers for what is left of the engine's 30 s (TCP) / 120 s
    (UDP) for the same question;
  - an alert's answer for 10 s; with a rule, the flush follows anyway.

  A kept answer isn't asked about again, so the Network Monitor counts a
  program's connections to one remote once per answer, not each connection.
- `NET_POLICY_FLUSH` after a rule change, and `NET_POLICY_SHUTDOWN` (team,
  peer; an empty address or port 0 matches any; returns the count) for each
  live connection that the changed rules now deny and the old ones didn't.
- `NET_POLICY_DETACH` when the server quits.

**DNS answers**, so the server can name addresses: the kernel passes each UDP
datagram from port 53 that answers what a program was allowed to send there,
as `NET_POLICY_DNS_ANSWER` (`net_policy_dns`: team, server; then the
message). There are no copies of queries: the answer's header (its id) stands
for the query, so names count only from servers the program was allowed to
ask and, as before, only from the system's DNS servers. DNS over TCP isn't
passed on.

## When the server ends

- **Quits** (`NET_POLICY_DETACH`): everything is allowed, as without a
  firewall, until the server runs again.
- **Dies** (killed, crashed): the kernel notices on its next question. Then
  outgoing connections are allowed, so the computer keeps its network, and
  incoming ones are refused, so services here are never opened by a crash.
  The answers it gave stay in force (rule answers until the next server
  flushes them). launch_daemon starts the server again.

Unlike #678 nothing is denied after a timeout: an alert nobody answers holds
the connection until the program gives up (a blocking TCP `connect()` after
75 s, with "Operation would block").

The Network Monitor needs no hook: `get_next_socket_stat()` already returns
each socket's owner team, addresses and protocol on stock Haiku.

## Tests

`tests/server-test.sh` drives the server in the test VM with pscli and real
programs against `network/policy` version 2 (see docs/server.md).
