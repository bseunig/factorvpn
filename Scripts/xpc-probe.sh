#!/bin/zsh
# Acceptance test for the XPC channel (SPEC 5.5): wrongly signed clients must be rejected.
# Requires the activated extension of the build in /Applications.
set -euo pipefail
root=${0:A:h:h}
out=$root/build/xpc-probe
identity=${SIGN_IDENTITY:-Apple Development}
mkdir -p $out

swiftc -swift-version 6 -O -o $out/probe \
  $root/Scripts/xpc-probe/main.swift $root/Shared/*.swift $root/FactorVPN/XPCClient.swift

failures=0
variant() {
  local name=$1 sign=$2 ident=$3 expected=$4
  cp $out/probe $out/$name
  codesign -f -s "$sign" -i "$ident" $out/$name 2>/dev/null
  local result code=0
  result=$($out/$name) || code=$?
  local actual=angenommen
  (( code == 1 )) && actual=abgewiesen
  (( code > 1 )) && actual=fehler
  if [[ $actual == $expected ]]; then
    print "OK      $name: $result"
  else
    print "FEHLER  $name: erwartet $expected, Ergebnis: $result"
    failures=$((failures + 1))
  fi
}

variant adhoc-app-kennung - dev.seunig.FactorVPN abgewiesen
variant team-fremde-kennung "$identity" dev.seunig.FactorVPN.probe abgewiesen
variant team-app-kennung "$identity" dev.seunig.FactorVPN angenommen

(( failures == 0 )) && print "Alle Fälle wie erwartet." || { print "$failures Fall/Fälle abweichend."; exit 1; }
