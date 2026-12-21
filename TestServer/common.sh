# Shared by run-log-audit.sh and run-soak-test.sh (zsh, sourced). Expects $root and $out.
path+=($HOME/.orbstack/bin)
command -v docker >/dev/null || { print -u2 "docker fehlt (OrbStack starten)"; exit 2; }

# The app's VPN configuration by its service ID (the name changed in stage 5).
service=$(scutil --nc list | awk '/\[VPN:dev\.seunig\.FactorVPN\]/ { for (i = 1; i <= NF; i++) if ($i ~ /^[0-9A-F-]{36}$/) { print $i; exit } }')
app=/Applications/FactorVPN.app
container=factorvpn-testserver
probe=$root/build/xpc-probe/team-app-kennung
current_server=

[[ -x $probe ]] || { print -u2 "$probe fehlt; zuerst Scripts/xpc-probe.sh ausführen"; exit 2; }
pgrep -qf "$app/Contents/MacOS/FactorVPN" && { print -u2 "FactorVPN läuft noch; bitte beenden"; exit 2; }
[[ -n $service ]] && scutil --nc status $service >/dev/null 2>&1 || { print -u2 "VPN-Konfiguration von FactorVPN fehlt"; exit 2; }

check() { # name result detail
  if [[ $2 == 0 ]]; then print "BESTANDEN  $1${3:+ ($3)}"; else print "FEHLER     $1${3:+ ($3)}"; fi
}
note() { print "HINWEIS    $*"; }
now() { date '+%Y-%m-%d %H:%M:%S'; }
vpn_state() { scutil --nc status $service 2>/dev/null | head -1; }
wait_state() { # state seconds
  for _ in {1..$2}; do [[ $(vpn_state) == $1 ]] && return 0; sleep 1; done
  return 1
}
app_running() { pgrep -qf "$app/Contents/MacOS/FactorVPN"; }
quit_app() {
  pkill -TERM -f "$app/Contents/MacOS/FactorVPN"
  for _ in {1..10}; do app_running || return 0; sleep 1; done
}
stop_tunnel() {
  [[ $(vpn_state) == Disconnected ]] && return 0
  scutil --nc stop $service; wait_state Disconnected 20
}
extension_pid() { pgrep -f 'dev\.seunig\.FactorVPN\.Tunnel\.systemextension/Contents/MacOS/' | head -1; }
logs_since() { /usr/bin/log show --start "$1" --info --debug --predicate 'subsystem == "dev.seunig.FactorVPN"' 2>/dev/null; }
server_count() { docker logs $container 2>&1 | grep -c "$1"; }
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
    --sysctl net.ipv6.conf.all.disable_ipv6=0 -p 1194:1194/udp -p 1195:1195/tcp \
    -v $root/TestServer/pki:/pki factorvpn-testserver $1 split >/dev/null
  for _ in {1..30}; do docker logs $container 2>&1 | grep -q "Initialization Sequence Completed" && break; sleep 1; done
  local profile=udp
  case $1 in 5) profile=tcp-tc2;; 8) profile=udp-static-challenge;; esac
  sed -E "s/^remote 127\.0\.0\.1 (119[45])$/remote $server_ip \1/" $root/TestServer/pki/profiles/$profile.ovpn > $out/tunnel.ovpn
  current_server=$1
}

launch() { # action [extra --env arguments]
  local action=$1; shift
  open -n --env FACTORVPN_TEST_ACTION=$action \
    --env FACTORVPN_TEST_PROFILE_BASE64=$(base64 -i $out/tunnel.ovpn) --env FACTORVPN_TEST_POLICY=never \
    --env FACTORVPN_TEST_USERNAME=test --env FACTORVPN_TEST_AUTH=${AUTH:-passwordCode} \
    --env FACTORVPN_TEST_PASSWORD=factorvpn-test --env FACTORVPN_TEST_TOTP_SECRET=${TOTP_SECRET:-JBSWY3DPEHPK3PXP} \
    "$@" $app
}

prepare_server() {
  docker build -q -t factorvpn-testserver $root/TestServer >/dev/null || exit 2
  server_ip=${SERVER_IP:-$(ipconfig getifaddr $(route -n get default | awk '/interface:/ {print $2}'))}
  [[ -n $server_ip ]] || { print -u2 "Adresse der primären Schnittstelle nicht gefunden"; exit 2; }
  print "Server unter $server_ip; Ergebnisse in $out"
}
