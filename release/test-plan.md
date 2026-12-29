# Test plan: PowerSnitch

PowerSnitch needs the connection policy `network/policy`, version 2
(RenkuOS/Source PR #2435), which no released system has. So the package is
tested twice:

- **`haiku-b6-test`** (stock R1/beta6, no policy): the standard checks
  (release-test.md) and `not-supported`, `server`, `rules`. The package
  requires `net_policy >= 2`, so pkgman refuses it there; these checks
  run from a source build (`make`) and show what the app does without the
  policy: the server says it is missing, and the app says so once.
- **`powersnitch-vm`** (QEMU, `~/VMs/powersnitch/run.sh`, SSH port 2229;
  Renku with the #2435 network stack and policy modules in
  `/boot/system/non-packaged/add-ons/kernel/network/`): `renku-filter`,
  a real connection held and released by the installed package.

KVM can't run while a VirtualBox VM is running: shut `haiku-b6-test` down
before starting `powersnitch-vm`, and the other way round.

## Fixtures

None. Network traffic is real (curl to example.com through QEMU's user
network).

## Fresh state

The settings directory holds both the app's settings and the server's
rules; stop the server before deleting it, or it writes its rules back:

    launch_roster stop x-vnd.powersnitch-server
    rm -rf ~/config/settings/PowerSnitch
    launch_roster start x-vnd.powersnitch-server; sleep 2

On `powersnitch-vm` the filter is live and incoming connections are asked
about: the empty rules hold the next SSH login with an alert nobody
answers. Run the lines above and this one in a single SSH session:

    pscli add-rule '{"Action":"Allow","Process":"/boot/system/bin/sshd","Direction":"Incoming"}'

Kill any PowerSnitch team left from earlier (it's single-launch: a new
launch hands off to the old one): `kill $(ps | awk '/apps\/PowerSnitch/ && !/awk/ { print $2 }')`.

## Feature checks

### not-supported

On `haiku-b6-test`, after the standard launch step (the app started from a
shell, log to `/tmp/app.log`).

Steps: wait 5 s for the popup titled "Not supported". Take a screenshot and
save its OCR text (`ocr-find.sh SHOT --text > $E/haiku-screen.txt`). Click
"Bummer" (or press Escape). The main window stays open, its status in red.

PASS when: `haiku-screen.txt` has "Bummer" and "isn't supported"; after the
click, a second screenshot shows the main window and no popup.

### server

On `haiku-b6-test`.

Steps: `launch_roster info x-vnd.powersnitch-server` (the job is enabled and
running), then `pscli state > /tmp/server.txt`; copy it to
`$E/haiku-server.txt`.

PASS when: `haiku-server.txt` has `"filter": 1` (no connection filter in this
kernel; 0 would mean active, 2 taken by another server).

### rules

On `haiku-b6-test`, from the fresh state.

Steps: `pscli rules > /tmp/rules.txt`; copy it to `$E/haiku-rules.txt`. In
the app's Rules tab, the factory rules are listed (DNS, DHCP, discovery,
software updates, time).

PASS when: `haiku-rules.txt` has "Software updates" (the factory rules were
created on first start).

### renku-filter

On `powersnitch-vm`, with the same `.hpkg` installed (`pkgman install -y
/tmp/<hpkg>`; the hooked stack stays, it's in `non-packaged`). Start from
the fresh state. pscli answers the alert; the server may also start the
app (`--alerts`) to show it, and that window closes by itself once
answered.

Steps (run in the guest; output to `$E/renku-filter.txt`):

    pscli state | grep -q '"filter": 0' && echo "PASS filter active" || echo "FAIL filter active"
    rm -f ~/c1.log
    (curl -s -o /dev/null -w 'curl %{http_code}\n' http://example.com/ > ~/c1.log 2>&1 &)
    sleep 3
    A=$(pscli alerts | sed -n 's/^alert \([0-9]*\).*curl.*/\1/p' | head -1)
    [ -n "$A" ] && echo "PASS unknown connection raises an alert" || echo "FAIL no alert"
    [ ! -s ~/c1.log ] && echo "PASS curl is held meanwhile" || echo "FAIL curl not held"
    pscli resolve $A allow domain forever; sleep 3
    grep -q 'curl 200' ~/c1.log && echo "PASS allowing releases the held connection" \
        || echo "FAIL allowing releases the held connection: $(cat ~/c1.log)"
    pscli rules | grep -q '"example.com"' && echo "PASS domain rule kept" || echo "FAIL domain rule kept"

Afterwards: `pscli remove-rules curl`.

PASS when: every line of `renku-filter.txt` starts with PASS, including
"PASS allowing releases the held connection". Add `os:` with `uname -a` and
the installed package (`ls /boot/system/packages | grep '^powersnitch-'`)
to its top, so it shows the tested artifact.

The full suite (`tests/server-test.sh`) runs against
a source build in `~/ps`, not the package; run it before the release
build, not as release evidence.
