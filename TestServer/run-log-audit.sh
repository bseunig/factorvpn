#!/bin/zsh
# Log audit (SPEC 9, stage 6): the secrets of the test server must appear in no log.
#   TestServer/run-log-audit.sh --profile   writes and opens a configuration profile that makes the
#                                           private values and debug messages of dev.seunig.FactorVPN
#                                           visible; install it in System Settings > General > Device
#                                           Management (macOS 27 ignores Enable-Private-Data in
#                                           /Library/Preferences/Logging and in OSLogPreferences)
#   TestServer/run-log-audit.sh             the audit
#   sudo TestServer/log-audit-root.sh build/log-audit/<run>   places only root can read
# Remove the profile afterwards in the same pane.
# Level "Ausführlich" with core messages. Scenarios: UDP with renegotiations, auth token, TCP with
# tls-crypt-v2, static challenge, two rejected codes. Searched: the whole unified log of the time
# window (every subsystem), the log window's export, crash reports, ~/Library/Logs, /Library/Logs,
# /var/log, the app container and the system's VPN configuration.
# Needs the Debug build in /Applications, FactorVPN not running, Scripts/xpc-probe.sh run once, OrbStack.
set -uo pipefail
root=${0:A:h:h}
if [[ ${1:-} == --profile ]]; then
  profile=$root/build/log-audit/FactorVPN-Protokollpruefung.mobileconfig
  mkdir -p ${profile:h}
  cat > $profile <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>PayloadContent</key>
  <array>
    <dict>
      <key>Subsystems</key>
      <dict>
        <key>dev.seunig.FactorVPN</key>
        <dict>
          <key>DEFAULT-OPTIONS</key>
          <dict>
            <key>Enable-Private-Data</key><true/>
            <key>Level</key>
            <dict><key>Enable</key><string>Debug</string><key>Persist</key><string>Debug</string></dict>
          </dict>
        </dict>
      </dict>
      <key>PayloadIdentifier</key><string>dev.seunig.FactorVPN.logaudit.logging</string>
      <key>PayloadType</key><string>com.apple.system.logging</string>
      <key>PayloadUUID</key><string>$(uuidgen)</string>
      <key>PayloadVersion</key><integer>1</integer>
    </dict>
  </array>
  <key>PayloadDisplayName</key><string>FactorVPN Protokollprüfung (nur zum Testen)</string>
  <key>PayloadDescription</key><string>Zeigt private Werte und Debug-Meldungen von dev.seunig.FactorVPN im Systemprotokoll. Nach der Prüfung entfernen.</string>
  <key>PayloadIdentifier</key><string>dev.seunig.FactorVPN.logaudit</string>
  <key>PayloadScope</key><string>System</string>
  <key>PayloadType</key><string>Configuration</string>
  <key>PayloadUUID</key><string>$(uuidgen)</string>
  <key>PayloadVersion</key><integer>1</integer>
</dict>
</plist>
EOF
  plutil -lint $profile >/dev/null || exit 1
  open $profile
  print "Profil geöffnet: $profile"
  print "Installieren: Systemeinstellungen > Allgemein > Geräteverwaltung > „FactorVPN Protokollprüfung“"
  exit 0
fi
out=$root/build/log-audit/$(date +%Y%m%d-%H%M%S)
mkdir -p $out
source $root/TestServer/common.sh
reneg_wait=${RENEG_WAIT:-150}
container_dir=$HOME/Library/Containers/dev.seunig.FactorVPN/Data

prepare_server
trap 'docker rm -f $container >/dev/null 2>&1' EXIT
rm -f $container_dir/tmp/factorvpn-log-export-*.txt(N)
started=$(now)

scenario() { # label variant wait-seconds
  local label=$1 variant=$2 wait=$3; shift 3
  print "==> $label"
  start_server $variant
  launch connect --env FACTORVPN_TEST_VERBOSE=1 --env FACTORVPN_TEST_EXPORT_LOG=1
  if wait_state Connected 60; then
    check "$label: verbunden" 0
    ping -c 3 -t 6 10.8.0.1 >/dev/null 2>&1; check "$label: Tunnel nutzbar" $?
    sleep $wait
  else
    check "$label: verbunden" 1 "$(vpn_state)"
  fi
  stop_tunnel
  sleep 4   # the app polls the session log every 2 s and rewrites its export
  quit_app
  docker logs $container >> $out/server.log 2>&1
  no_secrets_held "$label"
}

{
  scenario "Variante 1, UDP, zwei Neuverhandlungen" 1 $reneg_wait
  scenario "Variante 2, Auth-Token" 2 $reneg_wait
  scenario "Variante 5, TCP mit tls-crypt-v2" 5 20
  AUTH=staticChallenge scenario "Variante 8, Static Challenge" 8 10

  print "==> Zwei abgelehnte Codes"
  start_server 1
  TOTP_SECRET=GEZDGNBVGY3TQOJQ launch connect --env FACTORVPN_TEST_VERBOSE=1 --env FACTORVPN_TEST_EXPORT_LOG=1
  sleep 90
  stop_tunnel; sleep 4; quit_app
  check "Abgelehnte Codes am Server" $([[ $(server_count "result=reject reason=code") -ge 2 ]]; print $?) \
    "$(server_count 'result=reject reason=code')"
  no_secrets_held "Nach den abgelehnten Codes"
} 2>&1 | tee $out/summary.txt
ended=$(now)
docker logs $container >> $out/server.log 2>&1

# --- What is searched for -------------------------------------------------------------------------
# Password (also directly followed by a code), both TOTP secrets, the password in Base64 (static
# challenge), auth tokens from auth-gen-token (prefix SESS_ID_), private key blocks.
cat > $out/patterns.ere <<'EOF'
factorvpn-test([^s]|$)
JBSWY3DPEHPK3PXP
GEZDGNBVGY3TQOJQ
ZmFjdG9ydnBuLXRlc3Q
SESS_ID_
BEGIN (EC |RSA |ENCRYPTED )?PRIVATE KEY
BEGIN OpenVPN tls-crypt-v2 client key
EOF
# Lines of the key material in the client profiles (tls-crypt-v2 client key, static key).
grep -vh -e '^-----' $root/TestServer/pki/tc2-client.key $root/TestServer/pki/static.key | grep -E '^[A-Za-z0-9+/=]{40,}$' > $out/keys.fixed
# TOTP codes of the whole time window, from the server's oathtool. Six digits also occur by chance,
# so they are searched only in FactorVPN's own log and hits are listed for a look.
start_epoch=$(date -j -f '%Y-%m-%d %H:%M:%S' "$started" +%s)
end_epoch=$(date -j -f '%Y-%m-%d %H:%M:%S' "$ended" +%s)
for secret in JBSWY3DPEHPK3PXP GEZDGNBVGY3TQOJQ; do
  docker exec $container oathtool --totp -b -N "@$start_epoch" -w $(( (end_epoch - start_epoch) / 30 + 2 )) $secret
done | sort -u > $out/codes.fixed

hits() { # label file... ; prints matching lines
  local found
  found=$( { grep -a -h -E -f $out/patterns.ere "$@"; grep -a -h -F -f $out/keys.fixed "$@"; } 2>/dev/null | head -20)
  if [[ -n $found ]]; then
    check "$1" 1 "Treffer"; print -r -- "$found" | sed 's/^/    /' | cut -c1-200
  else
    check "$1" 0
  fi
}

{
  print "==> Suche"
  # Our subsystem, kept for reading; then the whole log of the time window, streamed through grep.
  /usr/bin/log show --start "$started" --end "$ended" --info --debug --predicate 'subsystem == "dev.seunig.FactorVPN"' > $out/factorvpn.log 2>&1
  lines=$(wc -l < $out/factorvpn.log | tr -d ' ')
  hits "Protokoll von FactorVPN ($lines Zeilen)" $out/factorvpn.log
  # Private values: the username and the server address are logged with privacy .private.
  if grep -q "$server_ip" $out/factorvpn.log; then
    note "Private Werte sind im Protokoll sichtbar (Serveradresse gefunden); die Suche sieht alles"
  else
    check "Private Werte sichtbar (Profil aus --profile installiert)" 1 "$(grep -c '<private>' $out/factorvpn.log) Stellen <private>"
  fi
  grep -q "Ereignis\|SSL\|TLS" $out/factorvpn.log; check "Meldungen des Core (Ausführlich) im Protokoll" $?

  /usr/bin/log show --start "$started" --end "$ended" --info --debug 2>/dev/null > $out/all-subsystems.log
  lines=$(wc -l < $out/all-subsystems.log | tr -d ' ')
  # Each hit with the entry it belongs to (multi-line messages continue without a timestamp). /usr/bin/open
  # logs its options at Info level, including the --env of the test launch: that is the test setup
  # handing the test password to the debug build, not FactorVPN logging it.
  { grep -a -n -E -f $out/patterns.ere $out/all-subsystems.log; grep -a -n -F -f $out/keys.fixed $out/all-subsystems.log; } \
    | cut -d: -f1 | sort -n -u > $out/hit-lines.txt
  awk 'NR==FNR { hit[$1]=1; next } /^20[0-9][0-9]-/ { head=$0 } FNR in hit { print head " ⟶ " $0 }' \
    $out/hit-lines.txt $out/all-subsystems.log > $out/hit-entries.txt
  harness=$(grep -c ' open: (LaunchServices) \[com.apple.launchservices:open\] open2OptionsFromOptionsDictionary' $out/hit-entries.txt)
  other=$(grep -v ' open: (LaunchServices) \[com.apple.launchservices:open\] open2OptionsFromOptionsDictionary' $out/hit-entries.txt)
  if [[ -n $other ]]; then
    check "Ganzes vereinheitlichtes Protokoll ($lines Zeilen, alle Subsysteme)" 1 "Treffer"
    print -r -- "$other" | head -20 | cut -c1-260 | sed 's/^/    /'
  else
    check "Ganzes vereinheitlichtes Protokoll ($lines Zeilen, alle Subsysteme)" 0
  fi
  (( harness )) && note "$harness Treffer nur in den Startoptionen von /usr/bin/open (--env des Testaufbaus)"
  rm -f $out/all-subsystems.log $out/hit-lines.txt  # large; holds the test server's data at most

  # The app container is protected (App Data); without access for the terminal the search would see
  # nothing and pass. Then the root step searches it (sudo TestServer/log-audit-root.sh).
  container_readable=0
  if ls $container_dir/tmp >/dev/null 2>&1; then
    container_readable=1
    exports=($container_dir/tmp/factorvpn-log-export-*.txt(N))
    cp $exports $out/ 2>/dev/null
    check "Export des Protokollfensters vorhanden" $(( $#exports == 0 )) "$#exports Datei(en)"
    (( $#exports )) && {
      grep -q "\[Tunnel\]" $exports; check "Export enthält Meldungen der Extension" $?
      hits "Export des Protokollfensters" $exports
    }
  else
    exports=()
    print "NICHT GEPRÜFT  App-Container und Export des Protokollfensters: für dieses Terminal nicht lesbar (folgt im sudo-Schritt)"
  fi

  code_hits=$(grep -a -n -w -F -f $out/codes.fixed $out/factorvpn.log $exports 2>/dev/null | head -10)
  if [[ -n $code_hits ]]; then
    check "TOTP-Codes des Zeitraums ($(wc -l < $out/codes.fixed | tr -d ' ')) in FactorVPN-Protokollen" 1 "Treffer prüfen"
    print -r -- "$code_hits" | cut -c1-200 | sed 's/^/    /'
  else
    check "TOTP-Codes des Zeitraums ($(wc -l < $out/codes.fixed | tr -d ' ')) in FactorVPN-Protokollen" 0
  fi

  reports=( $HOME/Library/Logs/DiagnosticReports/*(N) /Library/Logs/DiagnosticReports/*(N) )
  recent=( ${(f)"$(find $HOME/Library/Logs/DiagnosticReports /Library/Logs/DiagnosticReports -type f -newermt "$started" 2>/dev/null)"} )
  recent=(${recent:#})
  (( $#recent )) && note "Neue Absturzberichte: ${(j:, :)recent:t}"
  hits "Absturzberichte (${#reports} Dateien)" $reports
  hits "~/Library/Logs" ${(f)"$(find $HOME/Library/Logs -type f -size -50M 2>/dev/null)"}
  hits "/Library/Logs (lesbarer Teil)" ${(f)"$(find /Library/Logs -type f -size -50M 2>/dev/null)"}
  hits "/var/log (lesbarer Teil)" ${(f)"$(find /var/log -type f -size -50M 2>/dev/null)"}
  # Binary plists as text.
  for plist in /Library/Preferences/com.apple.networkextension*.plist(N); do
    plutil -p $plist > $out/plist-${plist:t}.txt 2>/dev/null
  done
  hits "VPN-Konfiguration des Systems" $out/plist-*.txt(N)
  if (( container_readable )); then
    hits "App-Container (ohne tmp-Export)" ${(f)"$(find $container_dir -type f -size -50M ! -name 'factorvpn-log-export-*' 2>/dev/null)"}
  fi
  # Self-test of the search: a planted line must be found.
  print "factorvpn-test123456" > $out/selftest.txt
  [[ -n $(grep -a -E -f $out/patterns.ere $out/selftest.txt) ]]; check "Selbsttest der Suche findet Passwort+Code" $?
  rm -f $out/selftest.txt
} 2>&1 | tee -a $out/summary.txt

failures=$(grep -c "^FEHLER" $out/summary.txt)
print "Ergebnisse in $out; $failures Fehler. Danach: sudo TestServer/log-audit-root.sh $out, Profil entfernen"
(( failures == 0 ))
