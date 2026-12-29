# PowerSnitch

![PowerSnitch: Who's calling out? You decide. Screenshots of the Rules tab, the Network monitor and the alert asking about an incoming SSH connection](docs/hero.png)

An application firewall for Renku OS: it shows which program wants to connect
where, holds the connection and lets you allow or deny it, once or with a
rule. A native port of [SnitchBox](https://github.com/MatzeRunner8/SnitchBox)
(Windows, MIT) to the Haiku API.

**What it protects against:** programs that connect where you don't want
them to (telemetry, updaters, a game phoning home). It is no defence against
malware already running on the computer: on Haiku every program runs as the
same user, so a hostile one can answer its own alert, turn the filter off
through the server's messages, or stop the server (then nothing is filtered
until launch_daemon starts it again).

It needs **Renku OS with the connection policy** `network/policy`,
version 2 (the `net_policy = 2` resolvable; RenkuOS/Source pull request
#2435, not merged yet). On a system without it the app says once, in a
popup, that it isn't supported there, and nothing is filtered.

On Renku OS, PowerSnitch is also in [Spritz Depot](https://spritzdepot.desktoponfire.com/app/io.github.idumych.powersnitch), which installs it and follows new releases.

## Screenshots

![The alert window asking about an incoming SSH connection](docs/screenshots/renku-alert.png)

An alert: sshd wants to accept a connection; the decision becomes a rule.

![The Rules tab with factory and own rules](docs/screenshots/renku-rules.png)

Rules: the factory rules (DNS, DHCP, updates, time) and your own.

![The Network monitor with a connection denied by a blocklist](docs/screenshots/renku-network-monitor.png)

Network monitor: what each program connected to, with a blocklist hit.

## Parts

| Part | What it is | Docs |
|---|---|---|
| `network/policy` | the kernel holds new connections and asks the server; passes on DNS answers | docs/kernel-hook.md |
| `src/core` | rules, blocklists, profiles, DNS names (portable C++17, `make test`) | docs/core.md |
| `powersnitch_server` | connects the hook to the rules; started by launch_daemon | docs/server.md |
| `PowerSnitch` | alert window, rules, Network monitor, blocklists, settings | docs/app.md |
| `pscli` | the server's protocol from the command line | tools/pscli.cpp |

Build on Renku: `make` (app, server, pscli, tests); `sh packaging/build-hpkg.sh`
for the package. Translations: `make catkeys`, then `locales/<lang>.catkeys`.
