#!/bin/zsh
# Root part of the log audit (TestServer/run-log-audit.sh); start it yourself with sudo.
#   sudo TestServer/log-audit-root.sh build/log-audit/<run>
# Searches places only root can read and the app's container (protected as App Data; the terminal
# needs access to it, otherwise the result is "NICHT GEPRÜFT"), including the log window's export.
# It also deletes /Library/Preferences/Logging/Subsystems/dev.seunig.FactorVPN.plist, which a first
# version of the audit wrote: macOS 27 ignores Enable-Private-Data there, the audit uses a profile.
set -uo pipefail
[[ $EUID == 0 ]] || { print -u2 "Bitte mit sudo starten"; exit 2; }
run=${1:-}
[[ -n $run && -f $run/patterns.ere ]] || { print -u2 "Aufruf: sudo $0 build/log-audit/<Lauf> (Ordner mit patterns.ere)"; exit 2; }
old_config=/Library/Preferences/Logging/Subsystems/dev.seunig.FactorVPN.plist
[[ -f $old_config ]] && /bin/rm $old_config && print "Entfernt: $old_config"
user_home=$(dscl . -read /Users/${SUDO_USER:-$USER} NFSHomeDirectory | awk '{print $2}')
container=$user_home/Library/Containers/dev.seunig.FactorVPN/Data

search() { # label place...
  local label=$1; shift
  local found
  found=$(find "$@" -type f -size -50M -print0 2>/dev/null \
    | xargs -0 sh -c 'grep -a -l -E -f "$0/patterns.ere" "$@"; grep -a -l -F -f "$0/keys.fixed" "$@"' $run 2>/dev/null | sort -u)
  if [[ -n $found ]]; then
    print "FEHLER     $label: Treffer in"; print -r -- "$found" | sed 's/^/    /'
  else
    print "BESTANDEN  $label"
  fi
}

{
  for place in /private/var/root/Library/Containers/dev.seunig.FactorVPN.Tunnel /Library/Logs/DiagnosticReports \
               /var/log /private/var/root/Library/Logs; do
    if [[ -e $place ]]; then search "$place (nur root)" $place; else print "HINWEIS    $place fehlt"; fi
  done

  if ls $container/tmp >/dev/null 2>&1; then
    exports=($container/tmp/factorvpn-log-export-*.txt(N))
    if (( $#exports )); then
      print "BESTANDEN  Export des Protokollfensters vorhanden ($#exports Datei(en))"
      cp $exports $run/ && chown $SUDO_UID:$SUDO_GID $run/factorvpn-log-export-*.txt
      if grep -q "\[Tunnel\]" $exports; then print "BESTANDEN  Export enthält Meldungen der Extension"
      else print "FEHLER     Export enthält keine Meldungen der Extension"; fi
    else
      print "FEHLER     Export des Protokollfensters fehlt"
    fi
    for plist in $container/Library/Preferences/*.plist(N); do
      plutil -p $plist > $run/plist-app-${plist:t}.txt 2>/dev/null && chown $SUDO_UID:$SUDO_GID $run/plist-app-${plist:t}.txt
    done
    search "App-Container mit Export und Einstellungen" $container $run/plist-app-*.txt(N)
  else
    print "NICHT GEPRÜFT  App-Container $container: nicht lesbar (Terminal braucht Zugriff auf Daten anderer Apps oder Festplattenvollzugriff)"
  fi
} | tee $run/summary-root.txt
chown $SUDO_UID:$SUDO_GID $run/summary-root.txt 2>/dev/null
! grep -qE '^(FEHLER|NICHT GEPRÜFT)' $run/summary-root.txt
