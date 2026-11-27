# The PowerSnitch app

`src/app/`: a native Haiku app (`application/x-vnd.PowerSnitch`, single
launch) that shows and changes what powersnitch_server holds. It talks to the
server only through `src/common/Protocol.h` (ServerLink), so everything it
does can also be done with `pscli`.

Built from SnitchBox's XAML layouts and its one screenshot (the Network
Monitor), with Haiku's conventions; no other reference screenshots were used.

## Windows

- **Main window** — "Network filter" switch, mode and profile on top with a
  status ("Filter active" in the success colour; red when nothing is filtered
  or the server/kernel filter is missing); tabs:
  - **Rules**: search, list (on, action, program, rule, lifetime, profile;
    allow/deny in the success/failure colours), New rule…, Edit…, Turn
    on/off, Delete (not for factory rules), Clean up… (the core's plan,
    summarised in an alert first), Import…/Export… (.lsrules).
  - **Network monitor**: programs on the left with their icons and a red mark
    where something was denied or is being asked; connections on the right
    (state, program, remote, port, direction, count, last); Allow…/Deny…
    open the rule editor for the selected row; Clear history.
  - **Blocklists**: address with suggestions, Subscribe, list (on, name,
    entries, updated, address), Turn on/off, Update now, Remove, the result
    of the last download.
- **Alert window** — program icon and name, "wants to connect to … on port
  … (TCP)", details (address, program, other names), what the decision
  applies to (SnitchBox's scopes), lifetime (SnitchBox's list), Allow and
  Deny, how many connections wait. Floats above all windows, like SnitchBox's
  topmost alert; up to four at once, staggered; the last scope and lifetime
  are remembered. Closes by itself when a rule or the kernel's 60 s timeout
  answers it.
- **Rule editor** — action, program (with Choose…), direction, remote and
  its targets, port, protocol, lifetime, profile, high priority, notes;
  checks ports and addresses and says what is wrong.
- **Settings** (PowerSnitch ▸ Settings…, Alt+,) — incoming connections,
  daily blocklist updates, profiles (add, delete: rules of a deleted profile
  become rules for all profiles, after asking), profile per network (each
  connected or bound network: like other networks, no profile, a profile,
  don't switch automatically; and the profile for other networks), restore
  factory rules. Applies at once.
- **About** — BAboutWindow.

When the server quits, the app shows "Server not running" and closes its
alerts; when a server starts (launch_daemon, an update), the app subscribes
to it by itself.

Window positions and sizes are remembered (`~/config/settings/PowerSnitch/
app_settings`). The icon (`res/icon.rdef`, from `tools/make-icon.py`) is a blue
shield with a green check, readable at 16 px.

**Translations:** `make catkeys` collects `locales/en.catkeys` (231 texts),
including the core's (rule descriptions, lifetimes; listed in
`src/app/catalog/CoreStrings.cpp` by `tools/core-strings.py`, translated at run
time through `ps::Translate`). Every other `locales/<lang>.catkeys` is linked
into the app as a resource. German is included (`tools/make-de-catkeys.py`,
using SnitchBox's own German terms). Counts use ICU plural forms
(`src/app/Text.h`).

## Different from SnitchBox, on purpose

- Settings is a window (Settings… in the app menu), not a fourth tab.
- Deny is the alert's default button and the rightmost one (the safest
  choice, per the HIG); SnitchBox has Deny on the left and no default.
- The alert's close box denies this attempt and keeps no rule.
- Closing the main window quits the app; the server keeps filtering and
  starts the app again (alerts only, `--alerts`) when something asks. There
  is no tray icon; a Deskbar replicant could come later.
- No traffic chart and no data volumes (Haiku has no per-socket byte
  counters), no grouping by program type (SnitchBox's KnownApps is
  Windows-specific), no Windows services, signatures or language menu (the
  Locale preferences decide).

## Checked in the test VM

Main window with the server's rules; an alert raised by nettest, answered in
the window ("only port 443", Allow): nettest connected and the rule appeared
in the list at once; the Network Monitor with allowed and blocklist-denied
rows; the rule editor's port check; Settings: adding a profile, binding the
connected network to it (the server switched the active profile at once);
the Blocklists tab with an imported and a downloaded list; the app started
by the server for an alert with no window open (`--alerts`): only the alert
showed, Enter denied (nettest refused), and the app quit by itself.

Also checked: the German catalog (menus, tabs, plural forms: "1 Programm ·
3 Gegenstellen"); 15 pt system fonts (nothing clipped, icons and rows scale; the
default window size is capped at the screen); an alert answered with the
keyboard alone (Tab walks the scopes, the lifetime menu and the buttons, Space
picks, Enter is Deny); window position and size after quitting and starting
again (identical; the frame was lost before, fixed).
