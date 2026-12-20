#!/bin/zsh
# Acceptance of Etappe 2: runs the cases of SPEC 4.1 with CoreCheck (OPENVPN_FORCE_TUN_NULL)
# against the Docker test server. Takes about 11 minutes because of reneg-sec 70.
#   TestServer/run-core-tests.sh [case ...]   cases: fixed nocache provider token
set -euo pipefail
root=${0:A:h:h}
path+=($HOME/.orbstack/bin)
command -v docker >/dev/null || { print -u2 "docker fehlt (OrbStack starten)"; exit 2; }

out=$root/build/core-tests/$(date +%Y%m%d-%H%M%S)
mkdir -p $out $root/TestServer/pki
container=factorvpn-testserver

print "==> Abhängigkeiten, CoreCheck und Server-Image bauen"
$root/Vendor/build.sh
xcodebuild -project $root/FactorVPN.xcodeproj -target CoreCheck -configuration Debug -allowProvisioningUpdates \
  build SYMROOT=$root/build/CoreCheck >$out/corecheck-build.log 2>&1 \
  || { tail -30 $out/corecheck-build.log; exit 2; }
docker build -q -t factorvpn-testserver $root/TestServer >/dev/null
corecheck=$root/build/CoreCheck/Debug/CoreCheck

start_server() {
  docker rm -f $container >/dev/null 2>&1 || true
  docker run -d --name $container --cap-add NET_ADMIN --device /dev/net/tun \
    -p 1194:1194/udp -p 1195:1195/tcp -v $root/TestServer/pki:/pki factorvpn-testserver $1 >/dev/null
  for _ in {1..30}; do
    docker logs $container 2>&1 | grep -q "Initialization Sequence Completed" && return 0
    sleep 1
  done
  docker logs $container 2>&1 | tail -20
  return 1
}

# name variant profile mode duration [reconnect-at]
run_case() {
  local name=$1 variant=$2 profile=$3 mode=$4 duration=$5 reconnect=${6:-}
  print "==> Fall $name (Server-Variante $variant, Profil $profile, $mode, ${duration}s)"
  start_server $variant
  local args=(--profile $root/TestServer/pki/profiles/$profile.ovpn --username test
              --password-env FACTORVPN_TEST_PASSWORD --totp-secret-env FACTORVPN_TEST_TOTP
              --mode $mode --duration $duration --verbose)
  [[ -n $reconnect ]] && args+=(--reconnect-at $reconnect)
  # Public test values from SPEC 11, passed via environment so they stay out of argv.
  FACTORVPN_TEST_PASSWORD=factorvpn-test FACTORVPN_TEST_TOTP=JBSWY3DPEHPK3PXP \
    $corecheck $args >$out/$name.json 2>$out/$name.client.log || true
  docker logs $container >$out/$name.server.log 2>&1
  docker rm -f $container >/dev/null
  python3 -I $root/TestServer/evaluate.py $name $out/$name.json $out/$name.server.log $out/$name.client.log \
    | tee -a $out/summary.txt
}

cases=($@)
if (( ! $#cases )); then cases=(fixed nocache provider token); fi
for c in $cases; do
  case $c in
    fixed)    run_case fixed 1 udp fixed 110 ;;
    nocache)  run_case nocache 1 udp-nocache fixed 110 ;;
    provider) run_case provider 1 udp-nocache provider 215 165 ;;
    token)    run_case token 2 udp provider 165 ;;
    *) print -u2 "Unbekannter Fall $c"; exit 2 ;;
  esac
done

print "\nErgebnisse in $out"
! grep -q "^FEHLGESCHLAGEN" $out/summary.txt
