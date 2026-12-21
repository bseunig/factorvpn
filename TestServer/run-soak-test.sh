#!/bin/zsh
# Acceptance of stage 6: long run with short renegotiation (reneg-sec 70) and the app quit.
#   TestServer/run-soak-test.sh [variant ...]      default: 3 2, each SOAK_MINUTES (60) long
# Variant 3 needs a fresh, unused code for every renegotiation; variant 2 renews with the auth token.
# Passes when the tunnel stays connected the whole time: no state other than Connected, the same
# extension process, no reconnect, at least one successful renegotiation per 70 s, no rejected
# login, under 1 % ping loss through the tunnel. caffeinate keeps the Mac awake; keep the lid open
# or an external display connected. Needs the Debug build in /Applications, FactorVPN not running,
# Scripts/xpc-probe.sh run once, OrbStack.
set -uo pipefail
root=${0:A:h:h}
out=$root/build/soak/$(date +%Y%m%d-%H%M%S)
mkdir -p $out
source $root/TestServer/common.sh
minutes=${SOAK_MINUTES:-60}
variants=($@)
(( $#variants )) || variants=(3 2)

prepare_server
caffeinate -i -s -w $$ &!
trap 'docker rm -f $container >/dev/null 2>&1; kill ${ping_pid:-} 2>/dev/null' EXIT

soak() { # variant
  local variant=$1 since pid start_rss end_rss samples=0 bad=0 pid_changes=0 last_state
  print "==> Variante $variant, $minutes Minuten"
  start_server $variant
  since=$(now)
  launch connect
  if ! wait_state Connected 60; then
    check "Variante $variant: verbunden" 1 "$(vpn_state)"; quit_app; stop_tunnel; return
  fi
  check "Variante $variant: verbunden" 0
  sleep 3
  quit_app
  app_running; check "Variante $variant: App beendet" $(( $? == 0 ))
  pid=$(extension_pid); start_rss=$(ps -o rss= -p $pid | tr -d ' ')
  local ok_before=$(server_count "result=ok") resets_before=$(server_count "TLS: soft reset")
  local rejects_before=$(server_count "result=reject")
  ping -i 1 -t $((minutes * 60)) 10.8.0.1 > $out/ping-$variant.txt 2>&1 &
  ping_pid=$!
  local end=$(( SECONDS + minutes * 60 )) next_report=$(( SECONDS + 600 ))
  while (( SECONDS < end )); do
    last_state=$(vpn_state)
    samples=$((samples + 1))
    if [[ $last_state != Connected ]]; then
      bad=$((bad + 1)); print "$(now) $last_state" >> $out/states-$variant.txt
    fi
    [[ $(extension_pid) == $pid ]] || { pid_changes=$((pid_changes + 1)); pid=$(extension_pid); }
    if (( SECONDS >= next_report )); then
      print "    $(now): $(( $(server_count 'TLS: soft reset') - resets_before )) Neuverhandlungen, $bad Abweichungen, Speicher $(ps -o rss= -p $pid | tr -d ' ') KB"
      next_report=$(( SECONDS + 600 ))
    fi
    sleep 5
  done
  wait $ping_pid 2>/dev/null; ping_pid=
  end_rss=$(ps -o rss= -p $pid | tr -d ' ')
  logs_since "$since" > $out/client-$variant.log
  docker logs $container > $out/server-$variant.log 2>&1

  local resets=$(( $(server_count "TLS: soft reset") - resets_before ))
  local auths=$(( $(server_count "result=ok") - ok_before ))
  local rejects=$(( $(server_count "result=reject") - rejects_before ))
  local expected=$(( minutes * 60 / 70 - 1 ))
  check "Variante $variant: durchgehend verbunden" $(( bad > 0 )) "$samples Proben, $bad nicht verbunden"
  check "Variante $variant: dieselbe Extension" $(( pid_changes > 0 )) "$pid_changes Wechsel"
  check "Variante $variant: Neuverhandlungen" $(( resets < expected )) "$resets, erwartet mindestens $expected"
  check "Variante $variant: keine abgelehnte Anmeldung" $(( rejects > 0 )) "$auths angenommen, $rejects abgelehnt"
  grep -qE "Ereignis (RECONNECTING|DISCONNECTED)|Neuverbinden nach|verlangt eine neue Anmeldung" $out/client-$variant.log; rc=$?
  check "Variante $variant: kein Neuverbinden in der Extension" $(( rc == 0 ))
  local loss=$(awk -F', ' '/packet loss/ { for (i = 1; i <= NF; i++) if ($i ~ /packet loss/) { sub(/%.*/, "", $i); print $i } }' $out/ping-$variant.txt)
  check "Variante $variant: Paketverlust unter 1 %" $([[ -n $loss ]] && (( loss < 1.0 )); print $?) "${loss:-?} % ($(grep -E 'packets transmitted' $out/ping-$variant.txt))"
  note "Variante $variant: Speicher der Extension $start_rss KB → $end_rss KB"
  stop_tunnel; check "Variante $variant: getrennt" $?
  no_secrets_held "Variante $variant nach dem Trennen"
}

for variant in $variants; do soak $variant; done 2>&1 | tee -a $out/summary.txt
grep -qE "factorvpn-test([^s]|$)|JBSWY3DPEHPK3PXP" $out/client-*.log; rc=$?
check "Keine Geheimnisse im Protokoll" $(( rc == 0 )) | tee -a $out/summary.txt
failures=$(grep -c "^FEHLER" $out/summary.txt)
print "Ergebnisse in $out; $failures Fehler"
(( failures == 0 ))
