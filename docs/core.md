# PowerSnitch core

`src/core/` is the portable heart of PowerSnitch: C++17, POSIX only, no Haiku
headers. `make test` builds and runs `tests/core_test.cpp` (204 checks) on any
POSIX host; the same suite passes on Renku (hrev60107+570, gcc 13).

It is a port of SnitchBox's `src/SnitchBox.Core` (C#), file by file:

| SnitchBox | PowerSnitch | Notes |
|---|---|---|
| Basics.cs (IpKey, AddressRange, PortSet) | Address.h/.cpp | same semantics |
| Model.cs (Rule, Settings, Store, FactoryRules) | Model.h/.cpp, Json.h/.cpp | config.json with the same keys; own small JSON reader/writer |
| Matching.cs (RuleSet, AlertRules) | RuleSet.h/.cpp | same scores, tie rules, blocklist exemption |
| Cleanup.cs | Cleanup.h/.cpp | same; the user's 15 → 4 case passes with Haiku paths |
| LsRules.cs | LsRules.h/.cpp | same keys; `snitchbox-service` dropped |
| Packets.cs (DnsReader, HostCache) | Dns.h/.cpp | packet parsing and RST building dropped (the kernel hook works on sockets) |
| Profiles.cs | Profiles.h/.cpp | line-for-line; all of SnitchBox's profile tests ported |
| Engine.cs | Engine.h/.cpp | per request instead of per packet, see below |

## What is different on purpose

- **Requests, not packets.** `Engine::Decide(Request)` answers Allow, Deny or
  Held; held requests are answered later through `hooks.answer(id, allow)`,
  which the server turns into `NET_POLICY_VERDICTS`. There is nothing to
  re-inject and no RST to forge: the kernel holds the connection back.
- **One-time answers** are remembered for the same question (program, remote,
  port, protocol, direction) for 30 s (TCP) / 120 s (UDP), so a program's
  immediate retries don't raise a new alert. On Windows the held flow's own
  TTL had that effect.
- **Paths are case-sensitive** (BFS). A rule "curl" matches `/…/curl`, not
  `/…/CURL`. Paths use `/`; temporary folders are `/boot/system/cache/tmp/`
  and `/tmp/`.
- **No services, no Windows components.** Instead one component,
  `@package-updates` (pkgman, HaikuDepot, SoftwareUpdater), recognised only at
  their exact paths in the read-only `/boot/system` package tree.
- **Factory rules for Haiku:** DNS to the system's DNS servers, DHCP and
  discovery into the local network, software updates, NTP for the Time
  preferences.
- **"Until quit"** keys on the team id (Haiku doesn't reuse them soon).
- **Translation** goes through `ps::Translate` (the app sets it to its
  catalog); the core's strings are English.
- **Not ported:** traffic volumes per program/remote (Haiku has no per-socket
  byte counters yet), KnownApps and Windows program names (display only; a
  Haiku list can come with the UI), the blocklist downloader (it will use
  Haiku's network kit in the server).

## Host names come from DNS answers

Rules by host and domain, blocklists, and the names in the alert window all
come from observed DNS answers (`Engine::DnsQuerySent` / `DnsAnswerReceived`),
never from reverse lookups that anyone could fake. The kernel passes the
answers to the server (`NET_POLICY_DNS_ANSWER`, see kernel-hook.md), not the
queries: the server passes each answer's header as its query to
`DnsQuerySent`, then the answer to `DnsAnswerReceived`, keyed by the DNS
server and the query id. DNS over TCP and encrypted
DNS (DoH) give no names; then the address is shown, as in SnitchBox.
