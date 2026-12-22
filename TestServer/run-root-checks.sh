#!/bin/zsh
# Acceptance checks of Etappe 4 that need root; run as yourself in Terminal, it asks for the sudo password.
#   TestServer/run-root-checks.sh
# 1. Memory of the extension (SPEC 5.2) for the login modes password + code, password only and static
#    challenge: while connected the test secrets and the profile's private key must be found
#    (positive control), after disconnecting not anymore.
# 2. Another user (SPEC 5.5): "nobody" sees only that a VPN is active and cannot touch this
#    user's On-Demand copy.
# Needs the Debug build in /Applications with its extension active, FactorVPN not running,
# Scripts/xpc-probe.sh run once, OrbStack. The core files hold the test secrets; they stay in a
# root-only folder and are deleted at the end.
set -uo pipefail
root=${0:A:h:h}
path+=($HOME/.orbstack/bin)
# The app's VPN configuration by its service ID: the name changed from "FactorVPN Test" to "FactorVPN"
# in stage 5 and only follows when the app saves the configuration again.
service=$(scutil --nc list | awk '/\[VPN:dev\.seunig\.FactorVPN\]/ { for (i = 1; i <= NF; i++) if ($i ~ /^[0-9A-F-]{36}$/) { print $i; exit } }')
app=/Applications/FactorVPN.app
container=factorvpn-testserver
probe=$root/build/xpc-probe/team-app-kennung
out=$root/build/root-checks/$(date +%Y%m%d-%H%M%S)
mkdir -p $out

[[ $EUID != 0 ]] || { print -u2 "Bitte ohne sudo starten; das Skript fragt selbst."; exit 2; }
[[ -x $probe ]] || { print -u2 "$probe fehlt; zuerst Scripts/xpc-probe.sh ausführen"; exit 2; }
pgrep -qf "$app/Contents/MacOS/FactorVPN" && { print -u2 "FactorVPN läuft noch; bitte beenden"; exit 2; }
command -v docker >/dev/null || { print -u2 "docker fehlt (OrbStack starten)"; exit 2; }
sudo -v || exit 2

check() { if [[ $2 == 0 ]]; then print "BESTANDEN  $1${3:+ ($3)}"; else print "FEHLER     $1${3:+ ($3)}"; fi }
vpn_state() { scutil --nc status $service 2>/dev/null | head -1; }
wait_state() { for _ in {1..$2}; do [[ $(vpn_state) == $1 ]] && return 0; sleep 1; done; return 1; }
quit_app() {
  pkill -TERM -f "$app/Contents/MacOS/FactorVPN"
  for _ in {1..10}; do pgrep -qf "$app/Contents/MacOS/FactorVPN" || return 0; sleep 1; done
}
launch() { # action [auth mode]
  open -n --env FACTORVPN_TEST_ACTION=$1 --env FACTORVPN_TEST_PROFILE_BASE64=$(base64 -i $out/tunnel.ovpn) \
    --env FACTORVPN_TEST_POLICY=never --env FACTORVPN_TEST_USERNAME=test --env FACTORVPN_TEST_AUTH=${2:-passwordCode} \
    --env FACTORVPN_TEST_PASSWORD=factorvpn-test --env FACTORVPN_TEST_TOTP_SECRET=JBSWY3DPEHPK3PXP $app
}

coredir=$(sudo mktemp -d /private/var/tmp/factorvpn-core.XXXXXX)
probedir=$(mktemp -d /tmp/factorvpn-probe.XXXXXX)
cleanup() {
  sudo rm -rf $coredir; rm -rf $probedir
  docker rm -f $container >/dev/null 2>&1
}
trap cleanup EXIT
cp $probe $probedir/probe; chmod 755 $probedir $probedir/probe

# Counts of password, Base32 secret, decoded key (also as UTF-16) in a core file of the extension.
scan() { # label
  local pid core=$coredir/$1.core
  pid=$(pgrep -f "dev.seunig.FactorVPN.Tunnel.systemextension/Contents/MacOS/dev.seunig.FactorVPN.Tunnel" | head -1)
  [[ -n $pid ]] || { print "keine Extension"; return 1; }
  sudo lldb --batch -p $pid -o "process save-core --style modified-memory $core" -o "process detach" >$out/$1-lldb.txt 2>&1
  sudo test -s $core || { print "kein Abzug (siehe $out/$1-lldb.txt)"; return 1; }
  sudo perl $root/TestServer/memory-scan.pl $core $key_line $key_hex
  print "Abzug $(sudo stat -f %z $core | awk '{printf "%.0f MB", $1/1048576}')" >&2
  sudo rm -f $core
}

server_ip=$(ipconfig getifaddr $(route -n get default | awk '/interface:/ {print $2}'))
docker build -q -t factorvpn-testserver $root/TestServer >/dev/null || exit 2
# A throwaway client certificate: the server does not ask for it, but the profile carries its key.
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -sha256 -nodes -days 30 \
  -subj "/CN=factorvpn-testclient" -keyout $out/client.key -out $out/client.crt 2>/dev/null
key_line=$(sed -n 2p $out/client.key)
key_hex=$(openssl ec -in $out/client.key -text -noout 2>/dev/null | awk '/^priv:/ {p=1; next} /^pub:/ {p=0} p' | tr -d ' :\n')
key_hex=${key_hex: -64}
[[ ${#key_line} -ge 40 && ${#key_hex} == 64 ]] || { print -u2 "Testschlüssel nicht erzeugt"; exit 2; }
none="0 0 0 0 0 0 0 0"

start_server() { # variant profile
  docker rm -f $container >/dev/null 2>&1
  docker run -d --name $container --cap-add NET_ADMIN --device /dev/net/tun \
    --sysctl net.ipv6.conf.all.disable_ipv6=0 -p 1194:1194/udp \
    -v $root/TestServer/pki:/pki factorvpn-testserver $1 split >/dev/null
  for _ in {1..30}; do docker logs $container 2>&1 | grep -q "Initialization Sequence Completed" && break; sleep 1; done
  {
    sed "s/^remote 127.0.0.1 1194$/remote $server_ip 1194/" $root/TestServer/pki/profiles/$2.ovpn
    print "<cert>\n$(<$out/client.crt)\n</cert>\n<key>\n$(<$out/client.key)\n</key>"
  } > $out/tunnel.ovpn
}

# One login mode: found while connected, gone after disconnecting.
memory_of() { # label auth-mode variant profile
  print "==> Speicher: $1"
  start_server $3 $4
  launch connect $2
  if wait_state Connected 60; then
    check "$1: Tunnel verbunden" 0
    sleep 3
    counts=$(scan connected-$2)
    print "    Treffer (Passwort, Secret, Schlüssel, Passwort UTF-16, Secret UTF-16, privater Schlüssel als PEM, Wert, Wert umgekehrt): $counts"
    read -r pw sec key pw16 sec16 pem raw rev <<< "$counts"
    check "$1: Positivkontrolle" $(( (pw > 0 && pem + raw + rev > 0) ? 0 : 1 )) "$counts"
  else
    check "$1: Tunnel verbunden" 1 "$(vpn_state)"
  fi
  scutil --nc stop $service; wait_state Disconnected 20
  quit_app
  sleep 5
  counts=$(scan disconnected-$2)
  check "$1: nach dem Trennen nichts mehr im Speicher" $([[ $counts == $none ]]; print $?) "$counts"
}

start_server 1 udp

{
  print "==> Verbunden"
  launch connect
  if wait_state Connected 90; then
    check "Tunnel verbunden" 0
    sleep 3
    counts=$(scan connected)
    print "    Treffer (Passwort, Secret, Schlüssel, Passwort UTF-16, Secret UTF-16, privater Schlüssel als PEM, Wert, Wert umgekehrt): $counts"
    read -r pw sec key pw16 sec16 pem raw rev <<< "$counts"
    check "Positivkontrolle: Zugangsdaten im Speicher gefunden" $(( (pw > 0 && sec > 0 && pem + raw + rev > 0) ? 0 : 1 )) "$counts"
    result=$(sudo -u nobody $probedir/probe status 2>&1); rc=$?
    check "Fremder Benutzer sieht nur den Zustand" $rc "$result"
    result=$(sudo -u nobody $probedir/probe ping 2>&1); rc=$?
    check "Fremder Benutzer: eigene Benutzer-ID erkannt" $([[ $rc == 0 && $result != *"Benutzer-ID $UID"* ]]; print $?) "$result"
  else
    check "Tunnel verbunden" 1 "$(vpn_state)"
  fi

  print "==> Nach dem Trennen"
  scutil --nc stop $service; wait_state Disconnected 20; check "Getrennt" $?
  quit_app
  sleep 5
  counts=$(scan disconnected)
  print "    Treffer: $counts"
  check "Keine Zugangsdaten mehr im Speicher der Extension" $([[ $counts == $none ]]; print $?) "$counts"

  memory_of "Nur Passwort" passwordOnly 9 udp
  memory_of "Static Challenge" staticChallenge 8 udp-static-challenge
  start_server 1 udp

  print "==> Fremder Benutzer und On-Demand-Kopie"
  launch ondemand-on
  sleep 8
  quit_app
  result=$(sudo -u nobody $probedir/probe foreign-copy debug 2>&1); rc=$?
  check "Fremder Benutzer kann die Kopie weder sehen noch löschen" $rc "$result"
  security find-generic-password -s dev.seunig.FactorVPN.ondemand /Library/Keychains/System.keychain >/dev/null 2>&1
  check "Kopie danach noch vorhanden" $?
  open -n --env FACTORVPN_TEST_ACTION=ondemand-off $app
  sleep 6
  quit_app
  scutil --nc stop $service; wait_state Disconnected 20
  security find-generic-password -s dev.seunig.FactorVPN.ondemand /Library/Keychains/System.keychain >/dev/null 2>&1; rc=$?
  check "On-Demand aus, Kopie gelöscht" $(( rc == 0 ))
  sleep 5
  counts=$(scan after-ondemand)
  # Our own buffers are overwritten, but Security.framework frees the ones it decrypted the item into
  # without clearing them. Reported, not failed: there is no API to clear them.
  if [[ $counts == $none ]]; then check "Nach On-Demand keine Zugangsdaten im Speicher" 0
  else print "HINWEIS    Nach On-Demand Reste in freigegebenem Speicher der Schlüsselbund-Bibliothek ($counts)"; fi
} 2>&1 | tee $out/summary.txt

failures=$(grep -c "^FEHLER" $out/summary.txt)
print "Ergebnisse in $out; $failures Fehler"
(( failures == 0 ))
