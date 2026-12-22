#!/bin/zsh
# Acceptance of Etappe 4 (login and security) against the Docker test server, split tunnel.
#   TestServer/run-auth-tests.sh [--activate] [--sleep] [phase ...]
# Phases: never onConnect always lockout tokens reuse ondemand static rejected orphan (default: all).
# Needs the Debug build in /Applications, FactorVPN not running, Scripts/xpc-probe.sh run once
# (for the diagnostics probe), OrbStack. Stages onConnect and always ask for Touch ID or the
# password; with --sleep you put the Mac to sleep once per stage when an alert asks for it.
# The network-change test switches Wi-Fi off for a few seconds.
set -uo pipefail
root=${0:A:h:h}
path+=($HOME/.orbstack/bin)
command -v docker >/dev/null || { print -u2 "docker fehlt (OrbStack starten)"; exit 2; }

activate=0 with_sleep=0
while [[ ${1:-} == --* ]]; do
  case $1 in --activate) activate=1;; --sleep) with_sleep=1;; *) print -u2 "Unbekannt: $1"; exit 2;; esac
  shift
done
phases=($@)
(( $#phases )) || phases=(never onConnect always lockout tokens reuse ondemand static rejected orphan)

# The app's VPN configuration by its service ID: the name changed from "FactorVPN Test" to "FactorVPN"
# in stage 5 and only follows when the app saves the configuration again.
service=$(scutil --nc list | awk '/\[VPN:dev\.seunig\.FactorVPN\]/ { for (i = 1; i <= NF; i++) if ($i ~ /^[0-9A-F-]{36}$/) { print $i; exit } }')
app=/Applications/FactorVPN.app
container=factorvpn-testserver
probe=$root/build/xpc-probe/team-app-kennung
out=$root/build/auth-tests/$(date +%Y%m%d-%H%M%S)
mkdir -p $out $root/TestServer/pki
wifi=${WIFI_DEVICE:-en0}
reneg_wait=${RENEG_WAIT:-150}
current_server=

[[ -x $probe ]] || { print -u2 "$probe fehlt; zuerst Scripts/xpc-probe.sh ausführen"; exit 2; }
pgrep -qf "$app/Contents/MacOS/FactorVPN" && { print -u2 "FactorVPN läuft noch; bitte beenden"; exit 2; }
[[ -n $service ]] && scutil --nc status $service >/dev/null 2>&1 || { print -u2 "VPN-Konfiguration von FactorVPN fehlt"; exit 2; }

check() { # name result detail
  if [[ $2 == 0 ]]; then print "BESTANDEN  $1${3:+ ($3)}"; else print "FEHLER     $1${3:+ ($3)}"; fi
}
note() { print "HINWEIS    $*"; }
ask() { # also as an alert, since the script's output is usually not on screen
  print "\a>>> $*"
  osascript -e "display alert \"FactorVPN-Test\" message \"$*\" giving up after 90" >/dev/null 2>&1 &!
}
# Touch ID / password sheets shown by LocalAuthentication since a time (any process of this user).
prompts_since() {
  /usr/bin/log show --start "$1" --predicate 'subsystem == "com.apple.LocalAuthentication"' 2>/dev/null \
    | grep -c "showing UI: <LACRemoteUIParams"
}
expect_prompts() { # label since expected
  local n=$(prompts_since "$2")
  check "$1: $3 Abfrage(n)" $([[ $n == $3 ]]; print $?) "$n gezeigt"
}
power_events() { pmset -g log | grep -cE "^[0-9-]+ [0-9:]+ [+-][0-9]+ (Sleep|Wake|DarkWake) "; }
vpn_state() { scutil --nc status $service 2>/dev/null | head -1; }
wait_state() { # state seconds
  for _ in {1..$2}; do [[ $(vpn_state) == $1 ]] && return 0; sleep 1; done
  return 1
}
wait_not_state() {
  for _ in {1..$2}; do [[ $(vpn_state) != $1 ]] && return 0; sleep 1; done
  return 1
}
app_running() { pgrep -qf "$app/Contents/MacOS/FactorVPN"; }
quit_app() { # only the instance this script launched from /Applications
  pkill -TERM -f "$app/Contents/MacOS/FactorVPN"
  for _ in {1..10}; do app_running || return 0; sleep 1; done
}
logs_since() { /usr/bin/log show --start "$1" --info --predicate 'subsystem == "dev.seunig.FactorVPN"' 2>/dev/null; }
server_count() { docker logs $container 2>&1 | grep -c "FACTORVPN-AUTH $1"; }
stop_tunnel() {
  [[ $(vpn_state) == Disconnected ]] && return 0
  scutil --nc stop $service; wait_state Disconnected 20
}
no_secrets_held() { # label
  local result
  sleep 2
  result=$($probe diagnostics 2>&1)
  check "$1: Extension hält keine Zugangsdaten" $([[ $result == "Übergaben 0, Sitzungen 0, mit Zugangsdaten 0" ]]; print $?) "$result"
}

start_server() { # variant
  [[ $current_server == $1 ]] && return
  docker rm -f $container >/dev/null 2>&1
  docker run -d --name $container --cap-add NET_ADMIN --device /dev/net/tun \
    --sysctl net.ipv6.conf.all.disable_ipv6=0 -p 1194:1194/udp \
    -v $root/TestServer/pki:/pki factorvpn-testserver $1 split >/dev/null
  for _ in {1..30}; do docker logs $container 2>&1 | grep -q "Initialization Sequence Completed" && break; sleep 1; done
  local profile=udp
  [[ $1 == 8 ]] && profile=udp-static-challenge
  sed "s/^remote 127.0.0.1 1194$/remote $server_ip 1194/" $root/TestServer/pki/profiles/$profile.ovpn > $out/tunnel.ovpn
  current_server=$1
}

launch() { # action policy [extra --env arguments]
  local action=$1 policy=$2; shift 2
  local args=(--env FACTORVPN_TEST_ACTION=$action)
  if [[ $policy != - ]]; then
    args+=(--env FACTORVPN_TEST_PROFILE_BASE64=$(base64 -i $out/tunnel.ovpn) --env FACTORVPN_TEST_POLICY=$policy
           --env FACTORVPN_TEST_USERNAME=test --env FACTORVPN_TEST_AUTH=${AUTH:-passwordCode}
           --env FACTORVPN_TEST_PASSWORD=factorvpn-test --env FACTORVPN_TEST_TOTP_SECRET=${TOTP_SECRET:-JBSWY3DPEHPK3PXP})
  fi
  (( activate )) && args+=(--env FACTORVPN_TEST_ACTIVATE=1)
  activate=0
  open -n $args "$@" $app
}

reconnect_check() { # label policy since seconds
  local label=$1 policy=$2 since=$3
  if [[ $policy == always ]]; then
    wait_state Disconnected 30
    ask "Stufe Immer: bitte den Mac entsperren (falls gesperrt) und die Touch-ID- bzw. Passwortabfrage bestätigen."
  fi
  if wait_state Connected $4; then
    sleep 2
    ping -c 2 -t 4 10.8.0.1 >/dev/null 2>&1; check "$label: Tunnel wieder verbunden und nutzbar" $?
  else
    check "$label: Tunnel wieder verbunden" 1 "$(vpn_state)"
  fi
  logs_since "$since" > $out/$policy-$label.log
  if [[ $policy == always ]]; then
    grep -q "verlangt eine neue Anmeldung" $out/$policy-$label.log; check "$label: Stufe Immer verlangt neue Anmeldung" $?
  else
    grep -q "Neuverbinden nach $label" $out/$policy-$label.log; check "$label: Neuverbinden ohne Abfrage" $?
    sleep 15   # a reconnect loop would show up within this time
    logs_since "$since" > $out/$policy-$label.log
    local count=$(grep -c "Neuverbinden nach" $out/$policy-$label.log)
    check "$label: genau ein Neuverbinden" $([[ $count == 1 ]]; print $?) "$count"
  fi
}

# Connect, two renegotiations with the app quit, network change, optionally sleep, disconnect.
phase_stage() { # policy
  local policy=$1 since ok_before ok_after
  print "==> Stufe $policy"
  start_server 1
  since=$(date '+%Y-%m-%d %H:%M:%S')
  [[ $policy != never ]] && ask "Gleich erscheint die Abfrage für „Mit „Entwicklung“ verbinden“: bitte mit Touch ID oder Passwort bestätigen."
  launch connect $policy
  if ! wait_state Connected 90; then
    check "Verbinden" 1 "$(vpn_state)"; quit_app; stop_tunnel; return
  fi
  check "Verbinden" 0
  expect_prompts "Verbinden" "$since" $([[ $policy == never ]] && print 0 || print 1)
  logs_since "$since" > $out/$policy-connect.log
  grep -q "Zugangsdaten übernommen.*Stufe $policy" $out/$policy-connect.log; check "Stufe $policy an die Extension übergeben" $?

  quit_app
  ok_before=$(server_count result=ok)
  since=$(date '+%Y-%m-%d %H:%M:%S')
  print "    App beendet; warte $reneg_wait s auf zwei Neuverhandlungen …"
  sleep $reneg_wait
  ok_after=$(server_count result=ok)
  logs_since "$since" > $out/$policy-reneg.log
  check "Zwei Neuverhandlungen bei beendeter App" $([[ $((ok_after - ok_before)) -ge 2 ]]; print $?) "$((ok_after - ok_before)) neue Anmeldungen"
  grep -qE "Ereignis (RECONNECTING|DISCONNECTED)" $out/$policy-reneg.log; rc=$?
  check "Neuverhandlung ohne Abbruch" $(( rc == 0 ))
  grep -qE "verlangt eine neue Anmeldung" $out/$policy-reneg.log; rc=$?
  check "Neuverhandlung ohne Abfrage" $(( rc == 0 ))
  [[ $(vpn_state) == Connected ]]; check "Tunnel nach Neuverhandlungen verbunden" $?
  expect_prompts "Neuverhandlung" "$since" 0

  since=$(date '+%Y-%m-%d %H:%M:%S')
  launch none -   # app running, so stage "always" can ask again; its start must not ask
  sleep 3
  print "    Netzwechsel: WLAN $wifi kurz aus …"
  networksetup -setairportpower $wifi off; sleep 5; networksetup -setairportpower $wifi on
  for _ in {1..60}; do [[ $(ipconfig getifaddr $wifi) == $server_ip ]] && break; sleep 1; done
  [[ $(ipconfig getifaddr $wifi) == $server_ip ]] || note "Adresse von $wifi hat sich geändert: $(ipconfig getifaddr $wifi)"
  reconnect_check Netzwechsel $policy "$since" 90
  sleep 3
  expect_prompts "App-Start und Netzwechsel" "$since" $([[ $policy == always ]] && print 1 || print 0)

  if (( with_sleep )); then
    since=$(date '+%Y-%m-%d %H:%M:%S')
    # pmset sleepnow only turned the display off with the lid closed; the user puts the Mac to sleep.
    local before=$(power_events) slept=1
    ask "Bitte jetzt Apple-Menü > Ruhezustand wählen, etwa 20 s warten, den Mac aufwecken und entsperren."
    for _ in {1..300}; do (( $(power_events) >= before + 2 )) && { slept=0; break; }; sleep 1; done
    check "Ruhezustand: Mac hat geschlafen und ist wieder wach" $slept
    if (( slept == 0 )); then
      sleep 5
      reconnect_check Ruhezustand $policy "$since" 180
      sleep 3
      expect_prompts "Ruhezustand" "$since" $([[ $policy == always ]] && print 1 || print 0)
    fi
  fi

  stop_tunnel; check "Getrennt" $?
  no_secrets_held "Stufe $policy nach dem Trennen"
  quit_app
  logs_since "$since" >> $out/$policy-all.log
}

phase_lockout() {
  print "==> Zwei abgelehnte Codes"
  start_server 1
  local rejects_before since
  rejects_before=$(server_count "result=reject reason=code")
  since=$(date '+%Y-%m-%d %H:%M:%S')
  TOTP_SECRET=GEZDGNBVGY3TQOJQ launch connect never
  wait_not_state Disconnected 30
  wait_state Disconnected 80; check "Versuch endet" $?
  sleep 70   # no further attempt may follow
  logs_since "$since" > $out/lockout.log
  check "Genau zwei Anmeldeversuche am Server" $([[ $(( $(server_count "result=reject reason=code") - rejects_before )) == 2 ]]; print $?) \
    "$(( $(server_count "result=reject reason=code") - rejects_before ))"
  grep -q "ein weiterer Versuch in" $out/lockout.log; check "Wiederholung im nächsten Zeitfenster" $?
  grep -q "nicht weiter versucht" $out/lockout.log; check "Meldung mit Hinweis auf die Uhr" $?
  quit_app
  no_secrets_held "Nach Abbruch"
}

phase_tokens() {
  print "==> Token abgelaufen und doppelt benutzt"
  start_server 1
  local since
  since=$(date '+%Y-%m-%d %H:%M:%S')
  launch token-expired never
  sleep 45
  logs_since "$since" > $out/token-expired.log
  grep -q "Start mit ungültigem oder abgelaufenem Token abgelehnt" $out/token-expired.log; check "Abgelaufenes Token abgelehnt" $?
  [[ $(vpn_state) == Disconnected ]]; check "Kein Tunnel mit abgelaufenem Token" $?
  quit_app
  since=$(date '+%Y-%m-%d %H:%M:%S')
  launch token-reuse never
  sleep 30
  logs_since "$since" > $out/token-reuse.log
  grep -q "Test: bereits benutztes Token" $out/token-reuse.log; check "Zweiter Start mit demselben Token versucht" $?
  grep -q "Start mit ungültigem oder abgelaufenem Token abgelehnt" $out/token-reuse.log; check "Doppelt benutztes Token abgelehnt" $?
  [[ $(vpn_state) == Disconnected ]]; check "Kein Tunnel mit benutztem Token" $?
  quit_app
  stop_tunnel
  no_secrets_held "Nach den Token-Tests"
}

phase_reuse() {
  print "==> Variante 3: benutzter Code wird abgelehnt, Wiederholung im nächsten Fenster"
  start_server 3
  local since hit=1
  for attempt in 1 2 3; do
    since=$(date '+%Y-%m-%d %H:%M:%S')
    launch connect-twice never
    sleep 8; wait_state Connected 70
    logs_since "$since" > $out/reuse-$attempt.log
    quit_app; stop_tunnel
    if grep -q "Code abgelehnt; ein weiterer Versuch" $out/reuse-$attempt.log; then hit=0; break; fi
    note "Zweite Anmeldung lag in einem neuen Zeitfenster; neuer Versuch"
  done
  check "Benutzter Code abgelehnt und einmal wiederholt" $hit
  if (( hit == 0 )); then
    grep -q "Tunnel aufgebaut" <(sed -n '/Code abgelehnt; ein weiterer Versuch/,$p' $out/reuse-$attempt.log)
    check "Wiederholung im nächsten Fenster verbunden" $?
  fi
  no_secrets_held "Nach Variante 3"
}

tokenless_start() { # start without token as macOS does for On-Demand; returns when it ended or connected
  scutil --nc start $service >/dev/null 2>&1
  wait_not_state Disconnected 10
  for _ in {1..150}; do [[ $(vpn_state) == (Connected|Disconnected) ]] && break; sleep 1; done
}

wait_ondemand() { # TRUE|FALSE
  # Read the output first: with pipefail, grep -q would turn scutil's SIGPIPE into a failure.
  local shown
  for _ in {1..15}; do shown=$(scutil --nc show $service 2>/dev/null); [[ $shown == *"OnDemandEnabled : $1"* ]] && return 0; sleep 1; done
  return 1
}

phase_ondemand() {
  print "==> On-Demand"
  start_server 1
  local since rejects_before
  # 1. Real On-Demand: macOS starts the tunnel from the copy. With On-Demand on, macOS holds the
  #    extension's packets to this Mac's own address, so the connection itself is not testable here.
  since=$(date '+%Y-%m-%d %H:%M:%S')
  launch ondemand-on never
  wait_ondemand TRUE; check "On-Demand eingeschaltet" $?
  sleep 10
  logs_since "$since" > $out/ondemand.log
  grep -q "Start ohne App mit der On-Demand-Kopie" $out/ondemand.log; check "macOS startet ohne App aus der Kopie" $?
  security dump-keychain -a /Library/Keychains/System.keychain > $out/system-keychain-acl.txt 2>&1
  awk '/dev.seunig.FactorVPN.ondemand/,/^keychain:/' $out/system-keychain-acl.txt > $out/ondemand-acl.txt
  decrypt_apps=$(awk '/authorizations.*decrypt/,/entry 1/' $out/ondemand-acl.txt | grep -cE "^ +[0-9]+: ")
  grep -A4 "authorizations.*decrypt" $out/ondemand-acl.txt | grep -q "dev.seunig.FactorVPN.Tunnel.systemextension"
  check "Nur die Extension darf die Kopie lesen" $([[ $? == 0 && $decrypt_apps == 1 ]]; print $?) "$decrypt_apps Programm(e)"
  quit_app
  launch ondemand-off -
  wait_ondemand FALSE; check "On-Demand ausgeschaltet" $?
  sleep 2
  security find-generic-password -s dev.seunig.FactorVPN.ondemand /Library/Keychains/System.keychain >/dev/null 2>&1; rc=$?
  check "Kopie beim Ausschalten gelöscht" $(( rc == 0 ))
  quit_app; stop_tunnel

  # 2. Start without token from the copy, as macOS does it.
  since=$(date '+%Y-%m-%d %H:%M:%S')
  launch ondemand-copy never
  sleep 6; quit_app
  tokenless_start
  [[ $(vpn_state) == Connected ]]; check "Start ohne Token und ohne App aus der Kopie verbunden" $?
  logs_since "$since" > $out/ondemand-start.log
  grep -q "Start ohne App mit der On-Demand-Kopie" $out/ondemand-start.log; check "Daten aus der Kopie" $?
  stop_tunnel
  no_secrets_held "Nach Start aus der Kopie"

  # 3. Wrong secret: two rejected codes, then further starts must not reach the server (SPEC 4.4).
  since=$(date '+%Y-%m-%d %H:%M:%S')
  rejects_before=$(server_count "result=reject reason=code")
  TOTP_SECRET=GEZDGNBVGY3TQOJQ launch ondemand-copy never
  sleep 6; quit_app
  for _ in 1 2 3; do tokenless_start; sleep 2; done
  logs_since "$since" > $out/ondemand-lockout.log
  check "Ohne App: genau zwei abgelehnte Codes bei drei Starts" \
    $([[ $(( $(server_count "result=reject reason=code") - rejects_before )) == 2 ]]; print $?) \
    "$(( $(server_count "result=reject reason=code") - rejects_before ))"
  grep -q "On-Demand-Start abgelehnt: Anmeldung zuletzt zweimal abgelehnt" $out/ondemand-lockout.log
  check "Weitere Starts nach der Sperre abgelehnt" $?

  # 4. Network errors: growing wait across starts (server stopped).
  docker stop $container >/dev/null; current_server=
  since=$(date '+%Y-%m-%d %H:%M:%S')
  launch ondemand-copy never
  sleep 6; quit_app
  for _ in 1 2 3; do tokenless_start; done
  logs_since "$since" > $out/ondemand-backoff.log
  grep -q "nach 1 Fehlschlägen; erster Versuch in 4 s" $out/ondemand-backoff.log && \
    grep -q "nach 2 Fehlschlägen; erster Versuch in 8 s" $out/ondemand-backoff.log
  check "Wachsende Wartezeit über Starts hinweg" $?
  launch ondemand-off -
  sleep 6
  security find-generic-password -s dev.seunig.FactorVPN.ondemand /Library/Keychains/System.keychain >/dev/null 2>&1; rc=$?
  check "Kopie gelöscht" $(( rc == 0 ))
  quit_app
  stop_tunnel
  no_secrets_held "Nach On-Demand"
}

phase_static() {
  print "==> Variante 8: Static Challenge, Code als Antwort"
  start_server 8
  local since ok_before
  ok_before=$(server_count "result=ok kind=code order=static-challenge")
  since=$(date '+%Y-%m-%d %H:%M:%S')
  AUTH=staticChallenge launch connect never
  if wait_state Connected 40; then
    sleep 2
    ping -c 2 -t 4 10.8.0.1 >/dev/null 2>&1; check "Static Challenge: verbunden und nutzbar" $?
  else
    check "Static Challenge: verbunden" 1 "$(vpn_state)"
  fi
  check "Server meldet SCRV1-Anmeldung mit gültigem Code" \
    $([[ $(( $(server_count "result=ok kind=code order=static-challenge") - ok_before )) -ge 1 ]]; print $?)
  logs_since "$since" > $out/static.log
  grep -q "SSL Handshake\|TLS" $out/static.log; note "Protokoll in $out/static.log"
  quit_app
  stop_tunnel
  no_secrets_held "Nach Static Challenge"
}

# Stage "Immer": the server rejects a renegotiation. The extension must not log in again by itself.
phase_rejected() {
  print "==> Abgelehnte Neuverhandlung in der Stufe Immer"
  start_server 1
  local since rejects_before rejects
  since=$(date '+%Y-%m-%d %H:%M:%S')
  ask "Gleich erscheint die Abfrage für „Mit „Entwicklung“ verbinden“: bitte mit Touch ID oder Passwort bestätigen."
  launch connect always
  if ! wait_state Connected 90; then
    check "Verbinden" 1 "$(vpn_state)"; quit_app; stop_tunnel; return
  fi
  quit_app
  rejects_before=$(server_count result=reject)
  docker exec $container touch /run/factorvpn/reject
  wait_state Disconnected 120; check "Sitzung endet nach der abgelehnten Neuverhandlung" $?
  sleep 45   # a retry in the next code window would show up within this time
  docker exec $container rm -f /run/factorvpn/reject
  rejects=$(( $(server_count result=reject) - rejects_before ))
  check "Keine zweite Anmeldung ohne Abfrage" $([[ $rejects == 1 ]]; print $?) "$rejects Ablehnung(en)"
  [[ $(vpn_state) == Disconnected ]]; check "Tunnel bleibt getrennt" $?
  logs_since "$since" > $out/rejected.log
  grep -q "ein weiterer Versuch in" $out/rejected.log; rc=$?
  check "Kein automatischer Versuch im Protokoll" $(( rc == 0 ))
  no_secrets_held "Nach abgelehnter Neuverhandlung"
}

copy_exists() { security find-generic-password -s dev.seunig.FactorVPN.ondemand /Library/Keychains/System.keychain >/dev/null 2>&1; }

# A copy left behind without On-Demand: what others can read of it, and that the next launch deletes it.
phase_orphan() {
  print "==> Verwaiste On-Demand-Kopie"
  start_server 1
  launch ondemand-copy never
  sleep 6; quit_app
  copy_exists; check "Kopie ohne On-Demand vorhanden" $?
  security find-generic-password -s dev.seunig.FactorVPN.ondemand /Library/Keychains/System.keychain > $out/orphan-attributes.txt 2>&1
  grep -q "ownerUserID" $out/orphan-attributes.txt; check "Attribute lesbar (Positivkontrolle)" $?
  grep -qE "username|remote|authMode|$server_ip" $out/orphan-attributes.txt; rc=$?
  check "Attribute nennen weder Benutzername noch Server" $(( rc == 0 ))
  launch none - --env FACTORVPN_TEST_PRUNE=1
  for _ in {1..20}; do copy_exists || break; sleep 1; done
  copy_exists; rc=$?
  check "App-Start löscht die verwaiste Kopie" $(( rc == 0 ))
  quit_app
  tokenless_start
  [[ $(vpn_state) == Disconnected ]]; check "Danach kein Start ohne Token" $?
  stop_tunnel
}

docker build -q -t factorvpn-testserver $root/TestServer >/dev/null || exit 2
server_ip=${SERVER_IP:-$(ipconfig getifaddr $(route -n get default | awk '/interface:/ {print $2}'))}
[[ -n $server_ip ]] || { print -u2 "Adresse der primären Schnittstelle nicht gefunden"; exit 2; }
print "Server unter $server_ip; Ergebnisse in $out"
# Never leave Wi-Fi off or On-Demand on, whatever happens.
trap 'networksetup -setairportpower $wifi on; docker rm -f $container >/dev/null 2>&1' EXIT

for phase in $phases; do
  case $phase in
    never|onConnect|always) phase_stage $phase ;;
    lockout) phase_lockout ;;
    tokens) phase_tokens ;;
    reuse) phase_reuse ;;
    ondemand) phase_ondemand ;;
    static) phase_static ;;
    rejected) phase_rejected ;;
    orphan) phase_orphan ;;
    *) print -u2 "Unbekannte Phase $phase" ;;
  esac
done 2>&1 | tee -a $out/summary.txt

logs_since "$(stat -f '%SB' -t '%Y-%m-%d %H:%M:%S' $out)" > $out/all.log
docker logs $container > $out/server.log 2>&1
grep -qE "factorvpn-test([^s]|$)|JBSWY3DPEHPK3PXP|GEZDGNBVGY3TQOJQ" $out/all.log $out/server.log; rc=$?
check "Keine Geheimnisse im Protokoll" $(( rc == 0 )) | tee -a $out/summary.txt
failures=$(grep -c "^FEHLER" $out/summary.txt)
print "Ergebnisse in $out; $failures Fehler"
(( failures == 0 ))
