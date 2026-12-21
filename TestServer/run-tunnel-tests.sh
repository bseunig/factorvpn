#!/bin/zsh
# Acceptance of Etappe 3: real tunnel through the System Extension against the Docker test server.
#   TestServer/run-tunnel-tests.sh [--activate] [split|full ...]
# Needs the Debug build in /Applications (Scripts/install-debug-build.sh), FactorVPN not running,
# and the VPN configuration "FactorVPN". The full tunnel routes all traffic of this Mac into
# the test container for about a minute; a watchdog stops the tunnel after 150 s in any case.
set -uo pipefail
root=${0:A:h:h}
path+=($HOME/.orbstack/bin)
command -v docker >/dev/null || { print -u2 "docker fehlt (OrbStack starten)"; exit 2; }

activate=0
if [[ ${1:-} == --activate ]]; then activate=1; shift; fi
modes=($@)
if (( ! $#modes )); then modes=(split full); fi

# The app's VPN configuration by its service ID: the name changed from "FactorVPN Test" to "FactorVPN"
# in stage 5 and only follows when the app saves the configuration again.
service=$(scutil --nc list | awk '/\[VPN:dev\.seunig\.FactorVPN\]/ { for (i = 1; i <= NF; i++) if ($i ~ /^[0-9A-F-]{36}$/) { print $i; exit } }')
app=/Applications/FactorVPN.app
container=factorvpn-testserver
out=$root/build/tunnel-tests/$(date +%Y%m%d-%H%M%S)
mkdir -p $out $root/TestServer/pki
failures=0
probe=

pgrep -qf "$app/Contents/MacOS/FactorVPN" && { print -u2 "FactorVPN läuft noch; bitte beenden"; exit 2; }
[[ -n $service ]] && scutil --nc status $service >/dev/null 2>&1 || { print -u2 "VPN-Konfiguration von FactorVPN fehlt"; exit 2; }

check() { # name condition-result detail
  if [[ $2 == 0 ]]; then print "BESTANDEN  $1${3:+ ($3)}"; else print "FEHLER     $1${3:+ ($3)}"; failures=$((failures + 1)); fi
}
iface() { route -n get $1 2>/dev/null | awk '/interface:/ {print $2}'; }
vpn_state() { scutil --nc status $service 2>/dev/null | head -1; }
wait_state() { # state seconds
  for _ in {1..$2}; do [[ $(vpn_state) == $1 ]] && return 0; sleep 1; done
  return 1
}
quit_app() { # only the instance this script launched from /Applications
  pkill -TERM -f "$app/Contents/MacOS/FactorVPN"
  for _ in {1..10}; do pgrep -qf "$app/Contents/MacOS/FactorVPN" || return 0; sleep 1; done
}

docker build -q -t factorvpn-testserver $root/TestServer >/dev/null || exit 2
# The extension's sockets leave via the primary interface only (OrbStack's bridge100 is not reachable
# from it), so the server is addressed via this Mac's own address there; OrbStack publishes the port on it.
primary_if=$(iface default)
server_ip=${SERVER_IP:-$(ipconfig getifaddr $primary_if)}
[[ -n $server_ip ]] || { print -u2 "Adresse der primären Schnittstelle nicht gefunden"; exit 2; }
cover=${COVER:-}
print "Server unter $server_ip ($primary_if)${cover:+, Abdeckroute $cover}"

for mode in $modes; do
  print "==> Modus $mode" | tee -a $out/summary.txt
  docker rm -f $container >/dev/null 2>&1
  docker run -d --name $container --cap-add NET_ADMIN --device /dev/net/tun \
    --sysctl net.ipv6.conf.all.disable_ipv6=0 -p 1194:1194/udp -p 8081:80/tcp \
    -v $root/TestServer/pki:/pki factorvpn-testserver 1 $mode "$cover" >/dev/null
  for _ in {1..30}; do docker logs $container 2>&1 | grep -q "Initialization Sequence Completed" && break; sleep 1; done
  sed "s/^remote 127.0.0.1 1194$/remote $server_ip 1194/" $root/TestServer/pki/profiles/udp.ovpn > $out/tunnel.ovpn
  docker exec -d $container sh -c 'tcpdump -n -l -i tun0 > /pki/tun0.txt 2>&1'
  docker exec -d $container sh -c 'tcpdump -n -l -i eth0 udp port 1194 > /pki/eth0.txt 2>&1'

  # Survives this script: never leave the Mac in a full tunnel.
  nohup zsh -c "sleep 150; scutil --nc stop '$service'" >/dev/null 2>&1 &
  watchdog=$!

  env_args=(--env FACTORVPN_TEST_PROFILE_BASE64=$(base64 -i $out/tunnel.ovpn)
            --env FACTORVPN_TEST_USERNAME=test --env FACTORVPN_TEST_AUTH=passwordCode
            --env FACTORVPN_TEST_PASSWORD=factorvpn-test --env FACTORVPN_TEST_TOTP_SECRET=JBSWY3DPEHPK3PXP)
  (( activate )) && env_args+=(--env FACTORVPN_TEST_ACTIVATE=1)
  activate=0
  if [[ $(vpn_state) != Disconnected ]]; then scutil --nc stop $service; wait_state Disconnected 20; fi
  started=$(date '+%Y-%m-%d %H:%M:%S')
  open -n $env_args $app
  # A tunnel still up from before must not count; wait until this launch has started connecting.
  for _ in {1..60}; do [[ $(vpn_state) != Disconnected ]] && break; sleep 1; done

  if wait_state Connected 90; then
    check "Tunnel verbunden" 0
    utun=$(iface 10.8.0.1)
    check "Tunnelnetz über $utun" $([[ $utun == utun* ]]; print $?)
    ping -c 3 -t 6 10.8.0.1 >$out/$mode-ping.txt 2>&1; check "Ping 10.8.0.1" $?
    ping6 -c 3 fd00:8::1 >$out/$mode-ping6.txt 2>&1; check "Ping fd00:8::1 (IPv6)" $?
    body=$(curl -s --max-time 5 http://10.8.0.1/); check "HTTP 10.8.0.1" $([[ $body == factorvpn-tunnel-ok ]]; print $?)
    body=$(curl -s --max-time 5 http://10.99.0.1/); check "HTTP 10.99.0.1 (geschobene Route)" $([[ $body == factorvpn-tunnel-ok ]]; print $?)
    body=$(curl -s -g --max-time 5 'http://[fd00:99::1]/'); check "HTTP [fd00:99::1] (IPv6-Route)" $([[ $body == factorvpn-tunnel-ok ]]; print $?)
    resolved=$(dscacheutil -q host -a name web.factorvpn.test | awk '/ip_address/ {print $2; exit}')
    check "DNS web.factorvpn.test" $([[ $resolved == 10.99.0.1 ]]; print $?) "$resolved"
    body=$(curl -s --max-time 5 http://web.factorvpn.test/); check "HTTP über Namen" $([[ $body == factorvpn-tunnel-ok ]]; print $?)
    if [[ -n $cover ]]; then
      check "Serveradresse für andere Prozesse im Tunnel" $([[ $(iface $server_ip) == utun* ]]; print $?) "$(iface $server_ip)"
      curl -s --max-time 3 http://$server_ip:8081/ >/dev/null
    fi
    probe=leak-check-$RANDOM.example.com
    dscacheutil -q host -a name $probe >/dev/null
    default_if=$(iface 1.1.1.1)
    [[ $mode == full ]] && scutil --dns >$out/$mode-dns.txt
    if [[ $mode == full ]]; then
      check "Standardroute im Tunnel" $([[ $default_if == utun* ]]; print $?) "$default_if"
      body=$(curl -s --max-time 5 http://10.98.0.1/); check "HTTP 10.98.0.1 (nur über Standardroute)" $([[ $body == factorvpn-tunnel-ok ]]; print $?)
    else
      check "Standardroute außerhalb des Tunnels" $([[ $default_if != utun* ]]; print $?) "$default_if"
      curl -s --max-time 3 http://10.98.0.1/ >/dev/null; rc=$?
      check "10.98.0.1 nicht durch den Tunnel" $(( rc == 0 ))
      scutil --dns >$out/$mode-dns.txt
      grep -qE "domain *: factorvpn\.test" $out/$mode-dns.txt; check "Split-DNS-Resolver für factorvpn.test" $?
    fi
    sleep 3
    /usr/bin/log show --start "$started" --info --predicate 'subsystem == "dev.seunig.FactorVPN"' >$out/$mode-log.txt 2>&1
    grep -q "Tunnelstatus connected: eigene Sitzung true, IPv4 true, IPv6 true, Server true" $out/$mode-log.txt
    check "Statusübergabe an die App" $?
  else
    check "Tunnel verbunden" 1 "$(vpn_state)"
    /usr/bin/log show --start "$started" --info --predicate 'subsystem == "dev.seunig.FactorVPN"' >$out/$mode-log.txt 2>&1
  fi

  scutil --nc stop $service
  wait_state Disconnected 20; check "Tunnel getrennt" $?
  kill $watchdog 2>/dev/null
  check "Routen entfernt" $([[ $(iface 10.99.0.1) != utun* ]]; print $?)
  quit_app

  docker exec $container sh -c 'pkill tcpdump; sleep 1' >/dev/null 2>&1
  docker logs $container >$out/$mode-server.log 2>&1
  cp $root/TestServer/pki/tun0.txt $out/$mode-tun0.txt
  cp $root/TestServer/pki/eth0.txt $out/$mode-eth0.txt
  docker rm -f $container >/dev/null

  outer=$(grep -cE "\.1194[: ]" $out/$mode-eth0.txt)
  check "Äußere Pakete auf eth0" $([[ $outer -gt 0 ]]; print $?) "$outer"
  grep -qE "\.1194[: ]" $out/$mode-tun0.txt; rc=$?
  check "Keine äußeren Pakete im Tunnel" $(( rc == 0 )) "$(wc -l < $out/$mode-tun0.txt | tr -d ' ') Zeilen im Mitschnitt"
  [[ -n $cover ]] && check "Anderer Verkehr zur Serveradresse im Tunnel" $(grep -q "> $server_ip.8081" $out/$mode-tun0.txt; print $?)
  if [[ $mode == full ]]; then
    check "Fremde DNS-Anfrage über den Tunnel" $(grep -q "query.*$probe" $out/$mode-server.log; print $?)
  else
    grep -q "query.*$probe" $out/$mode-server.log; rc=$?
    check "Fremde DNS-Anfrage nicht über den Tunnel" $(( rc == 0 ))
  fi
  grep -qE "factorvpn-test([^s]|$)|JBSWY3DPEHPK3PXP" $out/$mode-log.txt $out/$mode-server.log; rc=$?
  check "Keine Geheimnisse im Protokoll" $(( rc == 0 ))
done 2>&1 | tee -a $out/summary.txt

failures=$(grep -c "^FEHLER" $out/summary.txt)
print "Ergebnisse in $out; $failures Fehler"
(( failures == 0 ))
