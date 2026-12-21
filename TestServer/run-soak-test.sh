#!/bin/zsh
# Acceptance of stage 6: long run with short renegotiation (reneg-sec 70) and the app quit.
#   TestServer/run-soak-test.sh [variant ...]      default: 3 2, each SOAK_MINUTES (60) long
# Variant 3 needs a fresh, unused code for every renegotiation; variant 2 renews with the auth token.
# Passes when the tunnel stays connected the whole time: no state other than Connected, the same
# extension process, at least one successful renegotiation per 70 s, no rejected login, under 1 %
# ping loss through the tunnel, and no reconnect except the one the server forces when its auth token
# expires (variant 2: auth-gen-token 600). That one must follow the server's "token expired", log in
# again with a fresh code without the app, and be back within 3 s. caffeinate keeps the Mac awake; keep the lid open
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

# Prints: reconnects, those without a token expiry at the server in the 3 s before, longest gap from
# the expiry to CONNECTED, 1 if the last reconnect never finished. The server's log gives the start:
# the client's core lines are private and Info messages do not survive the hour.
reconnects() { # server-log (docker logs --timestamps) client-log
  awk '
    function day(x) { return x - 86400 * int(x / 86400) }
    function t(s,   a, zone) {   # "HH:MM:SS.ffffff" + "Z" or "+hhmm" as seconds of the UTC day
      split(substr(s, 1, 15), a, ":"); zone = 0
      if (match(s, /[+-][0-9][0-9][0-9][0-9]$/))
        zone = (substr(s, RSTART, 1) == "-" ? -1 : 1) * (substr(s, RSTART + 1, 2) * 3600 + substr(s, RSTART + 3, 2) * 60)
      return day(a[1] * 3600 + a[2] * 60 + a[3] - zone + 86400)
    }
    NR == FNR { if (/auth-token from client expired/) expiry[++m] = t(substr($1, 12)); next }
    /Ereignis RECONNECTING/ {
      n++; waiting = 1; start = -1; now = t($2)
      for (i = 1; i <= m; i++) if (!used[i] && day(now - expiry[i] + 86400) <= 3) { start = expiry[i]; used[i] = 1; break }
      if (start < 0) unexplained++
      next
    }
    /Ereignis CONNECTED/ && waiting {
      if (start >= 0) { gap = day(t($2) - start + 86400); if (gap > max) max = gap }
      waiting = 0
    }
    END { printf "%d %d %.2f %d", n, unexplained, max, waiting }' $1 $2
}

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
  local rejects_before=$(server_count "result=reject") expired_before=$(server_count "auth-token from client expired")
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
  docker logs --timestamps $container > $out/server-$variant.log 2>&1

  local resets=$(( $(server_count "TLS: soft reset") - resets_before ))
  local auths=$(( $(server_count "result=ok") - ok_before ))
  local rejects=$(( $(server_count "result=reject") - rejects_before ))
  local expected=$(( minutes * 60 / 70 - 1 ))
  check "Variante $variant: durchgehend verbunden" $(( bad > 0 )) "$samples Proben, $bad nicht verbunden"
  check "Variante $variant: dieselbe Extension" $(( pid_changes > 0 )) "$pid_changes Wechsel"
  check "Variante $variant: Neuverhandlungen" $(( resets < expected )) "$resets, erwartet mindestens $expected"
  check "Variante $variant: keine abgelehnte Anmeldung" $(( rejects > 0 )) "$auths angenommen, $rejects abgelehnt"
  local expired=$(( $(server_count "auth-token from client expired") - expired_before ))
  grep -qE "Ereignis DISCONNECTED|Neuverbinden nach|verlangt eine neue Anmeldung" $out/client-$variant.log; rc=$?
  check "Variante $variant: kein Abbruch und keine Neuverbindung durch die Extension" $(( rc == 0 ))
  local result=$(reconnects $out/server-$variant.log $out/client-$variant.log)
  local count=${result[(w)1]} unexplained=${result[(w)2]} longest=${result[(w)3]} pending=${result[(w)4]}
  check "Variante $variant: Neuverbindungen nur nach Ablauf des Tokens" $(( unexplained > 0 || pending > 0 || count != expired )) \
    "$count Neuverbindungen, $expired abgelaufene Tokens am Server"
  (( count )) && check "Variante $variant: Unterbrechung je Neuanmeldung höchstens 3 s" $(( longest > 3.0 )) "längste ${longest} s"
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
