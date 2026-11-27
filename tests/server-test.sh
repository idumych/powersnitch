#!/bin/bash
# server-test.sh — end-to-end tests of powersnitch_server in the PowerSnitch
# test VM (ssh alias powersnitch-vm; the hooked network stack loaded; ~/ps
# holds a build: make). Drives the server with build/pscli and real programs
# (curl, nettest). Starts from an empty configuration.
# LONG=1 adds the kernel's 60 s timeout for an unanswered alert.
# Prints PASS/FAIL per case and a summary; exit status = number of failures.
set -u
G() { ssh powersnitch-vm 'pk() { for t in $(ps | awk -v n="/$1" "index(\$1, n) { print \$(NF-3) }"); do kill $t; done; }; cd ~/ps; '"$*"; }
FAIL=0; PASS=0
check() {	# check NAME EXPECTED_SUBSTRING OUTPUT
	if grep -qF -- "$2" <<<"$3"; then echo "PASS $1"; PASS=$((PASS+1))
	else echo "FAIL $1: expected '$2', got: $(tr '\n' '|' <<<"$3" | cut -c1-400)"; FAIL=$((FAIL+1)); fi
}
start() { G "pk pscli; pk powersnitch_server; sleep 0.5; (build/powersnitch_server > ~/server.log 2>&1 &); sleep 1; (build/pscli watch > ~/watch.log 2>&1 &); sleep 0.5"; }
windows() { G 'hey application/x-vnd.PowerSnitch count Window 2>&1' | sed -n 's/.*"result" (B_INT32_TYPE) : \([0-9]*\).*/\1/p'; }
first_alert() { G "build/pscli alerts" | head -1 | sed -n 's/^alert \([0-9]*\).*/\1/p'; }
trap 'G "pk pscli; pk powersnitch_server; pk nettest" 2>/dev/null' EXIT

G "pk filtertest; pk nettest; rm -rf ~/config/settings/PowerSnitch"
start

echo "== start"
check "filter active" '"filter": 0' "$(G build/pscli state)"
check "factory rules" "Software updates" "$(G build/pscli rules)"

echo "== alert, answered"
G "(curl -s -o /dev/null -w 'curl %{http_code}\n' http://example.com/ > ~/c1.log 2>&1 &)"; sleep 2
ALERTS=$(G build/pscli alerts)
check "unknown connection raises an alert" "/boot/system/bin/curl" "$ALERTS"
check "alert names the host (DNS copies)" "example.com" "$ALERTS"
check "the app is told" "alerts changed" "$(G 'cat ~/watch.log')"
check "curl is held meanwhile" "" "$(G 'cat ~/c1.log')"
[ -z "$(G 'cat ~/c1.log')" ] && check "curl still waiting" x x || check "curl still waiting" x y
G "build/pscli resolve $(first_alert) allow domain forever"; sleep 2
check "allowing releases the held connection" "curl 200" "$(G 'cat ~/c1.log')"
check "domain rule kept" '"example.com"' "$(G build/pscli rules)"
check "allowed at once next time" "200" "$(G "curl -s -o /dev/null -w '%{http_code}' --max-time 10 http://example.com/")"
check "no alert left" "" "$(G build/pscli alerts)"
check "monitor row" "example.com (" "$(G build/pscli history | grep 'allowed: Allow outgoing connections to domain example.com')"

echo "== deny once, deny rule"
G "(/boot/home/nettest tcp 1.1.1.1 80 > ~/n1.log 2>&1 &)"; sleep 1.5
G "build/pscli resolve $(first_alert) deny any once"; sleep 1
check "deny once" "connect: Operation not allowed" "$(G 'cat ~/n1.log')"
check "a retry within 30 s is denied without asking" "Operation not allowed" "$(G /boot/home/nettest tcp 1.1.1.1 80)"
check "... and raised no alert" "" "$(G build/pscli alerts)"

echo "== a changed rule cuts live connections"
G 'build/pscli add-rule "{\"Action\":\"Allow\",\"Process\":\"/boot/home/nettest\",\"Remote\":\"Addresses\",\"Targets\":[\"1.0.0.1\"]}"'
G "(/boot/home/nettest hold 1.0.0.1 80 > ~/hold.log 2>&1 &)"; sleep 1.5
check "held connection allowed" "connect: OK" "$(G 'cat ~/hold.log')"
G 'build/pscli add-rule "{\"Action\":\"Deny\",\"Process\":\"/boot/home/nettest\",\"Remote\":\"Addresses\",\"Targets\":[\"1.0.0.1\"],\"HighPriority\":true}"'; sleep 1.5
check "deny rule cuts it" "hold ended" "$(G 'cat ~/hold.log')"
check "the cut is logged" "cut 1 connection" "$(G 'grep powersnitch /var/log/syslog | tail -5')"
G "build/pscli remove-rules nettest"

echo "== waiting attempts are counted"
for i in 1 2 3; do G "(/boot/home/nettest tcp 1.0.0.3 80 > /dev/null 2>&1 &)"; sleep 1.2; done
check "the app is told how many wait" "3 waiting" "$(G 'cat ~/watch.log')"
G "build/pscli resolve $(first_alert) deny any once"; sleep 0.5

echo "== a program that execs another doesn't pass on its rules"
G 'build/pscli add-rule "{\"Action\":\"Allow\",\"Process\":\"/boot/home/nettest\"}"'
G "build/pscli mode deny"
OUT=$(G "/boot/home/nettest exec 1.0.0.4 80 /boot/system/bin/curl -s -o /dev/null -w 'curl %{http_code}' --max-time 5 http://1.1.1.1/")
check "the first program is allowed" "connect: OK" "$OUT"
check "the exec'd one is judged as itself (denied)" "curl 000" "$OUT"
G "build/pscli mode alert; build/pscli remove-rules nettest"

echo "== restoring the factory rules"
G "build/pscli restore-factory; build/pscli restore-factory"
check "still one set of factory rules" "5" "$(G build/pscli rules | grep -c '"Factory": true')"

echo "== modes"
G "build/pscli mode deny"
check "silent deny" "Operation not allowed" "$(G /boot/home/nettest tcp 9.9.9.9 443)"
G "build/pscli mode allow"
check "silent allow" "connect: OK" "$(G /boot/home/nettest tcp 9.9.9.9 443)"
G "build/pscli mode alert"
G "build/pscli filter off"
check "filter off: allowed" "connect: OK" "$(G /boot/home/nettest tcp 9.9.9.10 443)"
G "build/pscli filter on"

echo "== blocklists"
G 'build/pscli add-rule "{\"Action\":\"Allow\",\"Process\":\"/boot/system/bin/curl\"}"'
G "printf '%s' '{\"name\": \"Test list\", \"denied-remote-domains\": [\"example.org\"]}' > ~/list.lsrules"
check "import" "imported 0 rules, 1 denied domains" "$(G 'build/pscli import ~/list.lsrules')"
check "blocklist beats \"allow curl\"" "000" "$(G "curl -s -o /dev/null -w '%{http_code}' --max-time 10 http://www.example.org/")"
check "the rest still allowed" "200" "$(G "curl -s -o /dev/null -w '%{http_code}' --max-time 10 http://example.com/")"
check "monitor names the blocklist" "Blocklist Test list" "$(G build/pscli history)"
ID=$(G "build/pscli blocklist add https://pgl.yoyo.org/adservers/serverlist.php?hostformat=hosts\&showintro=0\&mimetype=plaintext")
for i in $(seq 1 30); do G "grep -q 'blocklist $ID' ~/watch.log" && break; sleep 2; done
check "downloaded list (curl as the server's helper, not asked)" "blocklist $ID: updated" "$(G 'cat ~/watch.log')"
COUNT=$(G build/pscli state | grep -A6 "\"Id\": \"$ID\"" | sed -n 's/.*"Count": \([0-9]*\).*/\1/p')
[ "${COUNT:-0}" -gt 1000 ] && check "list has entries ($COUNT)" x x || check "list has entries (${COUNT:-0})" x y
check "list saved" "$ID.txt" "$(G 'ls ~/config/settings/PowerSnitch/blocklists')"

echo "== networks"
sleep 11
check "connected network identified by the gateway's address" '"id": "mac:' "$(G build/pscli state)"
check "remembered as the place" '"NetworkPlace": [' "$(G build/pscli state | tr -d '\n' | grep -o '"NetworkPlace": \[ *"mac')"

echo "== restart keeps everything"
start
check "rules survive a restart" '"example.com"' "$(G build/pscli rules)"
check "blocklists survive a restart" "Test list" "$(G build/pscli state)"
check "blocklist entries loaded" "000" "$(G "curl -s -o /dev/null -w '%{http_code}' --max-time 10 http://www.example.org/")"

if [ "${LONG:-0}" = 1 ]; then
	echo "== unanswered alert"
	T0=$(date +%s); OUT=$(G /boot/home/nettest tcp 8.8.8.8 853); T=$(( $(date +%s) - T0 ))
	check "nobody answers: denied after the kernel's timeout" "Operation not allowed" "$OUT"
	[ $T -ge 59 ] && check "after ~60 s (${T}s)" x x || check "after ~60 s (${T}s)" x y
fi

echo "== the app across a server restart"
G "pk PowerSnitch; (build/PowerSnitch --alerts > /dev/null 2>&1 &); sleep 2"
G "(/boot/home/nettest tcp 1.0.0.5 80 > /dev/null 2>&1 &)"; sleep 1.2
G "(/boot/home/nettest tcp 1.0.0.6 80 > /dev/null 2>&1 &)"; sleep 2
check "two alert windows open" "3" "$(windows)"
G "build/pscli resolve $(first_alert) deny any once"; sleep 2
check "one answered elsewhere: its window closes" "2" "$(windows)"
check "... and the app still answers (main window not left locked)" "result" \
	"$(G 'timeout 3 hey application/x-vnd.PowerSnitch get Title of Window 0 2>&1')"
start; sleep 2
WINDOWS=$(windows)
[ "${WINDOWS:-0}" != 2 ] && check "the old alert window closed (${WINDOWS:-app quit})" x x || check "the old alert window closed" x y
check "rules survive the app's reconnect" '"example.com"' "$(G build/pscli rules)"
G "pk PowerSnitch"

echo "== server gone"
G "pk powersnitch_server"; sleep 1
check "without the server nothing is filtered" "connect: OK" "$(G /boot/home/nettest tcp 9.9.9.11 443)"

echo "== $PASS passed, $FAIL failed"
exit $FAIL
