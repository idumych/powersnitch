#!/bin/bash
# server-test.sh — end-to-end tests of powersnitch_server in the PowerSnitch
# test VM (SSH: "ssh powersnitch-vm", or the command in $SSH; a kernel with
# network/policy version 2; ~/ps holds a build: make; /boot/home/nettest).
# Drives the server with build/pscli and real programs (curl, nettest).
# Starts from an empty configuration.
# The host (10.0.2.2 from the guest) holds TCP connections on 47010
# (HOLD_PORT) and forwards INBOUND_PORT on its loopback to the guest's 47020.
# Prints PASS/FAIL per case and a summary; exit status = number of failures.
set -u
SSH=${SSH:-ssh powersnitch-vm}
HOLD_PORT=${HOLD_PORT:-47010}
INBOUND_PORT=${INBOUND_PORT:-2287}
G() { $SSH 'pk() { for t in $(ps | awk -v n="/$1" "index(\$1, n) { print \$(NF-3) }"); do kill $t; done; }; cd ~/ps; '"$*"; }
FAIL=0; PASS=0
check() {	# check NAME EXPECTED_SUBSTRING OUTPUT
	if grep -qF -- "$2" <<<"$3"; then echo "PASS $1"; PASS=$((PASS+1))
	else echo "FAIL $1: expected '$2', got: $(tr '\n' '|' <<<"$3" | cut -c1-400)"; FAIL=$((FAIL+1)); fi
}
# SSH logins from the host are let in in the same login that starts the
# server: every later login's first SYN would wait for that answer
SSH_RULE='{"Action":"Allow","Direction":"Incoming","Protocol":"Tcp","Ports":"22","Remote":"Addresses","Targets":["10.0.2.2"]}'
start() { G "pk pscli; pk powersnitch_server; sleep 0.5; (build/powersnitch_server > ~/server.log 2>&1 &); sleep 1; build/pscli rules | grep -q '\"Ports\": \"22\"' || build/pscli add-rule '$SSH_RULE' > /dev/null; (build/pscli watch > ~/watch.log 2>&1 &); sleep 0.5"; }
windows() { G 'hey application/x-vnd.PowerSnitch count Window 2>&1' | sed -n 's/.*"result" (B_INT32_TYPE) : \([0-9]*\).*/\1/p'; }
first_alert() { G "build/pscli alerts" | head -1 | sed -n 's/^alert \([0-9]*\).*/\1/p'; }
trap 'G "pk pscli; pk powersnitch_server; pk nettest" 2>/dev/null' EXIT

G "pk policytest; pk nettest; rm -rf ~/config/settings/PowerSnitch"
start

echo "== start"
check "filter active" '"filter": 0' "$(G build/pscli state)"
check "factory rules" "Software updates" "$(G build/pscli rules)"

echo "== alert, answered"
G "(curl -s -o /dev/null -w 'curl %{http_code}\n' http://example.com/ > ~/c1.log 2>&1 &)"; sleep 2
ALERTS=$(G build/pscli alerts)
check "unknown connection raises an alert" "/boot/system/bin/curl" "$ALERTS"
check "alert names the host (DNS answers)" "example.com" "$ALERTS"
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
check "deny once" "connect: Connection refused" "$(G 'cat ~/n1.log')"
check "a retry within 30 s is denied without asking" "Connection refused" "$(G /boot/home/nettest tcp 1.1.1.1 80)"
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
check "silent deny" "Connection refused" "$(G /boot/home/nettest tcp 9.9.9.9 443)"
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

echo "== the host: TCP and UDP rules"
NT='{"Process":"/boot/home/nettest","Remote":"Addresses","Targets":["10.0.2.2"]'
G "build/pscli add-rule '$NT,\"Action\":\"Allow\",\"Protocol\":\"Tcp\",\"Ports\":\"$HOLD_PORT\"}'"
G "build/pscli add-rule '$NT,\"Action\":\"Deny\",\"Protocol\":\"Tcp\",\"Ports\":\"47011\"}'"
G "build/pscli add-rule '$NT,\"Action\":\"Allow\",\"Protocol\":\"Udp\",\"Ports\":\"47012\"}'"
G "build/pscli add-rule '$NT,\"Action\":\"Deny\",\"Protocol\":\"Udp\",\"Ports\":\"47013\"}'"
check "TCP allowed by a rule" "connect: OK" "$(G /boot/home/nettest tcp 10.0.2.2 $HOLD_PORT)"
check "TCP denied by a rule" "connect: Connection refused" "$(G /boot/home/nettest tcp 10.0.2.2 47011)"
check "UDP allowed by a rule" "sendto: OK" "$(G /boot/home/nettest udp 10.0.2.2 47012)"
check "UDP denied by a rule" "sendto: Operation not allowed" "$(G /boot/home/nettest udp 10.0.2.2 47013)"
G "(/boot/home/nettest hold 10.0.2.2 $HOLD_PORT > ~/hold2.log 2>&1 &)"; sleep 1
G "build/pscli add-rule '$NT,\"Action\":\"Deny\",\"Protocol\":\"Tcp\",\"Ports\":\"$HOLD_PORT\",\"HighPriority\":true}'"; sleep 1.5
check "a deny rule cuts the live connection to the host" "hold ended: EOF" "$(G 'cat ~/hold2.log')"
check "... and new ones are refused" "Connection refused" "$(G /boot/home/nettest tcp 10.0.2.2 $HOLD_PORT)"
G "build/pscli remove-rules nettest"

echo "== incoming"
G "(/boot/home/nettest listen 47020 2 > ~/listen.log 2>&1 &)"; sleep 0.5
(exec 3<>/dev/tcp/127.0.0.1/$INBOUND_PORT; cat <&3 > /dev/null) 2>/dev/null &
sleep 2
check "an incoming connection raises an alert" "in tcp /boot/home/nettest" "$(G build/pscli alerts)"
G "build/pscli resolve $(first_alert) allow any forever"
wait
check "allowed: accepted on the peer's next SYN" "accept: OK" "$(G 'cat ~/listen.log')"
check "the next one at once" "hello" "$(timeout 5 bash -c "exec 3<>/dev/tcp/127.0.0.1/$INBOUND_PORT; head -1 <&3")"
G "pk nettest; build/pscli remove-rules nettest"

echo "== the app across a server restart"
G "pk PowerSnitch; (build/PowerSnitch --alerts > /dev/null 2>&1 &); sleep 2"
G "(/boot/home/nettest tcp 1.0.0.5 80 > /dev/null 2>&1 &)"; sleep 1.2
G "(/boot/home/nettest tcp 1.0.0.6 80 > /dev/null 2>&1 &)"; sleep 2
check "two alert windows open" "3" "$(windows)"
G "build/pscli resolve $(first_alert) deny any once"; sleep 2
check "one answered elsewhere: its window closes" "2" "$(windows)"
check "... and the app still answers (main window not left locked)" "result" \
	"$(G 'timeout 3 hey application/x-vnd.PowerSnitch get Title of Window 0 2>&1')"
# the other one would be asked about again by the next server
G "pk nettest"
start; sleep 2
WINDOWS=$(windows)
[ "${WINDOWS:-0}" != 2 ] && check "the old alert window closed (${WINDOWS:-app quit})" x x || check "the old alert window closed" x y
check "rules survive the app's reconnect" '"example.com"' "$(G build/pscli rules)"
G "pk PowerSnitch"

echo "== the server quits"
G "hey application/x-vnd.PowerSnitch-server quit > /dev/null"; sleep 1
check "detached" "detached, everything is allowed" "$(G 'tail -20 /var/log/syslog')"
check "then nothing is filtered" "connect: OK" "$(G /boot/home/nettest tcp 9.9.9.11 443)"

echo "== the server killed"
start
G "build/pscli mode deny"
G "(/boot/home/nettest listen 47020 1 > ~/listen.log 2>&1 &)"
G 'kill -9 $(pidof powersnitch_server)'; sleep 1
check "outgoing is allowed" "connect: OK" "$(G /boot/home/nettest tcp 9.9.9.12 443)"
check "the kernel noticed" "is gone" "$(G 'tail -20 /var/log/syslog')"
(exec 3<>/dev/tcp/127.0.0.1/$INBOUND_PORT; cat <&3 > /dev/null) 2>/dev/null & sleep 4; kill $! 2>/dev/null
[ -z "$(G 'grep accept ~/listen.log')" ] && check "incoming is refused" x x || check "incoming is refused" x y
G "pk nettest"
# leaves no decider attached: start and quit cleanly (this login is up)
G "(build/powersnitch_server > /dev/null 2>&1 &); sleep 1; hey application/x-vnd.PowerSnitch-server quit > /dev/null"

echo "== $PASS passed, $FAIL failed"
exit $FAIL
