#!/bin/bash
# test-hook.sh — end-to-end tests of the Renku connection filter in the
# PowerSnitch test VM (ssh alias powersnitch-vm, multiplexed so that the
# guest's sshd accept() isn't asked again while a test holds connections).
#
# Needs in the guest: ~/filtertest, ~/nettest (tools/), the hooked stack loaded,
# fec0::15/64 on the interface. On the host: QEMU's hostfwd 127.0.0.1:$FWD ->
# guest :7000 (hostfwd_add). Host listeners are started here on port 18080.
# Prints PASS/FAIL per case and a summary; exit status = number of failures.
set -u
# HOST: the guest's ssh alias; FWD: the host port QEMU forwards to guest :7000
HOST=${HOST:-powersnitch-vm}
FWD=${FWD:-2240}
G() { ssh "$HOST" 'pk() { for t in $(ps | awk -v n="/$1" "index(\$1, n) { print \$(NF-3) }"); do kill $t; done; }; '"$*"; }
FAIL=0; PASS=0
check() {	# check NAME EXPECTED_SUBSTRING OUTPUT
	if grep -qF -- "$2" <<<"$3"; then echo "PASS $1"; PASS=$((PASS+1))
	else echo "FAIL $1: expected '$2', got: $(tr '\n' '|' <<<"$3")"; FAIL=$((FAIL+1)); fi
}
server() {	# server ARGS...: (re)start filtertest in the guest
	G "pk filtertest; sleep 0.3; (./filtertest $* > ft.log 2>&1 &) ; sleep 0.5; head -1 ft.log"
}

# host listeners: IPv4 + IPv6 TCP on 18080
python3 - <<'EOF' &
import socket, threading
def serve(fam, addr):
    s = socket.socket(fam); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    if fam == socket.AF_INET6: s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
    s.bind((addr, 18080)); s.listen(16)
    while True:
        c, _ = s.accept()
        threading.Thread(target=lambda c=c: (c.recv(1), c.close()), daemon=True).start()
for f, a in ((socket.AF_INET, '0.0.0.0'), (socket.AF_INET6, '::')):
    threading.Thread(target=serve, args=(f, a), daemon=True).start()
threading.Event().wait(600)
EOF
LISTENER=$!
trap 'kill $LISTENER 2>/dev/null; G "pk filtertest; pk nettest" 2>/dev/null' EXIT
sleep 1
H4=10.0.2.2; H6=fec0::2; DNS=10.0.2.3

echo "== no server: everything passes"
G "pk filtertest; pk nettest"; sleep 0.5
check "tcp4 unfiltered" "connect: OK" "$(G ./nettest tcp $H4 18080)"

echo "== server allowing all"
check "register" "registered port" "$(server)"
check "tcp4 allowed" "connect: OK" "$(G ./nettest tcp $H4 18080)"
# no IPv6 link under slirp here: "allowed" = anything but the filter's EPERM
OUT=$(G ./nettest tcp $H6 18080)
grep -q "not allowed" <<<"$OUT" && check "tcp6 allowed" allowed "$OUT" || check "tcp6 allowed" x x
check "tcp6 request logged" "[fec0::2]:18080: allow" "$(G cat ft.log)"
check "udp4 allowed" "sendto: OK" "$(G ./nettest udp $DNS 53)"
check "request logged" "out tcp team" "$(G cat ft.log)"
check "request names app" "nettest tcp" "$(G cat ft.log)"
check "loopback not asked" "connect:" "$(G './nettest tcp 127.0.0.1 22; ./nettest tcp ::1 22')"
check "loopback absent from log" "0" "$(G 'grep -c "127.0.0.1:22\|\[::1\]:22" ft.log')"

echo "== deny rules"
server -d $H4:18080 -d [$H6]:18080 -d $DNS:53 >/dev/null
check "tcp4 denied" "connect: Operation not allowed" "$(G ./nettest tcp $H4 18080)"
check "tcp4 other port allowed" "connect:" "$(G ./nettest tcp $H4 18081 | grep -v 'not allowed')"
check "tcp6 denied" "connect: Operation not allowed" "$(G ./nettest tcp $H6 18080)"
check "tcp6 denial logged" "[fec0::2]:18080: deny" "$(G cat ft.log)"
check "tcp4 non-blocking denied" "Operation not allowed" "$(G ./nettest tcpnb $H4 18080)"
check "udp connect denied" "connect (udp): Operation not allowed" "$(G ./nettest udpc $DNS 53)"
BEFORE=$(G "grep -c ' udp .*$DNS:53' ft.log")
OUT=$(G ./nettest udp $DNS 53 3)
check "udp sendto denied" "sendto: Operation not allowed" "$OUT"
check "udp denial cached (asked once for 3 sends)" "1" "$(( $(G "grep -c ' udp .*$DNS:53' ft.log") - BEFORE ))"
check "allowed host still works" "connect: OK" "$(G ./nettest tcp 1.1.1.1 80)"
# sendmsg() leaves sa_len 0: an allowed loopback send must not let later
# destinations through, and the server must see the real address
OUT=$(G ./nettest msg $DNS 53)
check "sendmsg after loopback still asked" "sendmsg: Operation not allowed" "$OUT"
check "sendmsg denial names the address" "$DNS:53: deny" "$(G cat ft.log)"

echo "== deny by app"
server -D curl >/dev/null
check "curl denied" "000" "$(G 'curl -s -o /dev/null -w "%{http_code}" --max-time 5 http://1.1.1.1/')"
check "nettest still allowed" "connect: OK" "$(G ./nettest tcp 1.1.1.1 80)"

echo "== incoming (accept)"
server -d 10.0.2.2 >/dev/null
G "(./nettest listen 7000 2 > ls.log 2>&1 &)"; sleep 0.5
python3 -c "
import socket
for i in range(2):
    try:
        s=socket.create_connection(('127.0.0.1',$FWD),timeout=3); s.settimeout(3); print(i, s.recv(10)); s.close()
    except Exception as e: print(i, 'err', e)
" >/dev/null 2>&1
check "incoming asked" " in tcp team" "$(G cat ft.log)"
check "incoming from denied peer not delivered" "0" "$(G 'grep -c "accept: OK" ls.log')"
G "pk nettest"
server >/dev/null
G "(./nettest listen 7000 1 > ls.log 2>&1 &)"; sleep 0.5
python3 -c "
import socket
s=socket.create_connection(('127.0.0.1',$FWD),timeout=3); s.settimeout(3); s.recv(10)" 2>/dev/null
sleep 0.5
check "incoming allowed" "accept: OK" "$(G cat ls.log)"

echo "== holding and timeouts"
server -w 3 >/dev/null
T0=$(date +%s); OUT=$(G ./nettest tcp $H4 18080); T=$(( $(date +%s) - T0 ))
check "held until verdict (3 s)" "connect: OK" "$OUT"
[ $T -ge 3 ] && check "held >= 3 s" x x || check "held >= 3 s (took ${T}s)" x y
server -n >/dev/null
G "(./nettest tcp $H4 18080 > nb.log 2>&1 &)"; sleep 2
G "pk filtertest"; sleep 2.5
check "server killed mid-request: fail open" "connect: OK" "$(G cat nb.log)"
check "after server death: unfiltered" "connect: OK" "$(G ./nettest tcp $H4 18080)"
if [ "${LONG:-0}" = 1 ]; then
	server -n >/dev/null
	T0=$(date +%s); OUT=$(G ./nettest tcp $H4 18080); T=$(( $(date +%s) - T0 ))
	check "no answer: denied after timeout" "Operation not allowed" "$OUT"
	[ $T -ge 59 ] && [ $T -le 63 ] && check "timeout ~60 s" x x || check "timeout ~60 s (took ${T}s)" x y
fi

echo "== DNS copies"
G "pk filtertest"; sleep 0.5
check "no server: DNS works" "200" "$(G 'curl -s -o /dev/null -w "%{http_code}" http://example.com/')"
server >/dev/null
G 'curl -s -o /dev/null http://example.com/'; sleep 0.5
LOG=$(G cat ft.log)
check "query copied" "dns query team" "$LOG"
check "answer copied with names (IPv4)" "example.com -> " "$LOG"
QID=$(grep -o 'dns query .*id 0x[0-9a-f]*' <<<"$LOG" | head -1 | grep -o '0x[0-9a-f]*$')
QPORT=$(grep -o 'dns query team [0-9]* [0-9.]*:[0-9]*' <<<"$LOG" | head -1 | grep -o '[0-9]*$')
check "answer matches query (id, local port)" "dns answer" "$(grep "id $QID" <<<"$LOG" | grep ":$QPORT ")"
check "IPv6 names from AAAA" "2606:" "$(grep 'dns answer' <<<"$LOG")"
check "query copied after its request was allowed" "allow" "$(grep -B1 'dns query' <<<"$LOG" | head -1)"
server -d $DNS:53 >/dev/null
G 'curl -s -o /dev/null --max-time 5 http://example.com/'; sleep 0.5
check "denied DNS query not copied" "0" "$(G 'grep -c "dns query" ft.log')"
server -S 2 >/dev/null
T0=$(date +%s); OUT=$(G ./nettest udp $DNS 53 200); T=$(( $(date +%s) - T0 ))
check "stalled server: all 200 queries still sent" "200" "$(grep -c 'sendto: OK' <<<"$OUT")"
[ $T -le 3 ] && check "stalled server: not held (${T}s)" x x || check "stalled server: not held (took ${T}s)" x y
check "stalled server: it really stopped" "stalled" "$(G cat ft.log)"

echo "== second server refused, abort"
server >/dev/null
check "second registration busy" "busy" "$(G './filtertest 2>&1 | head -1' | tr A-Z a-z)"
G "(./nettest hold 1.1.1.1 80 > hold.log 2>&1 &)"; sleep 1
check "abort counts the connection" "aborted 1 connection" "$(server -a 1.1.1.1:80; sleep 0.5; G cat ft.log)"
sleep 1
check "held connection cut" "hold ended" "$(G cat hold.log)"
G "for i in 1 2 3; do (./nettest hold 1.1.1.1 80 > hold\$i.log 2>&1 &); done"; sleep 1
check "abort cuts every match" "aborted 3 connection" "$(server -a 1.1.1.1:80; sleep 0.5; G cat ft.log)"


G "pk filtertest"
echo "== $PASS passed, $FAIL failed"
exit $FAIL
