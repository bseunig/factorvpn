#!/bin/zsh
# Acceptance test for the XPC channel (SPEC 5.5). Requires the activated extension of the build in
# /Applications.
#   Scripts/xpc-probe.sh            wrong signatures and oversized messages
#   Scripts/xpc-probe.sh --foreign  additionally as user "nobody" (asks for the sudo password);
#                                   needs a connected tunnel and an On-Demand copy of this user
set -euo pipefail
root=${0:A:h:h}
out=$root/build/xpc-probe
identity=${SIGN_IDENTITY:-Apple Development}
foreign=0
[[ ${1:-} == --foreign ]] && foreign=1
mkdir -p $out

# The extension accepts only its own build, which a bare tool states in an embedded Info.plist.
# DEBUG: a released extension takes no client with an Apple Development signature at all.
app_build=$(plutil -extract CFBundleVersion raw /Applications/FactorVPN.app/Contents/Info.plist)
build_probe() { # output build
  plutil -create xml1 $out/$1.plist
  plutil -insert CFBundleIdentifier -string dev.seunig.FactorVPN $out/$1.plist
  plutil -insert CFBundleVersion -string $2 $out/$1.plist
  swiftc -swift-version 6 -O -D DEBUG -o $out/$1 -Xlinker -sectcreate -Xlinker __TEXT -Xlinker __info_plist -Xlinker $out/$1.plist \
    $root/Scripts/xpc-probe/main.swift $root/Shared/*.swift $root/FactorVPN/XPCClient.swift
}
build_probe probe $app_build
build_probe probe-alt $((app_build - 1))

failures=0
report() { # name expected actual result
  if [[ $3 == $2 ]]; then print "OK      $1: $4"; else print "FEHLER  $1: erwartet $2, Ergebnis: $4"; failures=$((failures + 1)); fi
}
outcome() { case $1 in 0) print angenommen;; 1) print abgewiesen;; 3) print unerwartet;; *) print fehler;; esac }
variant() { # name sign identifier expected [mode]
  local name=$1 result code=0
  cp $out/${probe:-probe} $out/$name
  codesign -f -s "$2" -i "$3" $out/$name 2>/dev/null
  result=$($out/$name ${5:-ping}) || code=$?
  report "$name${5:+ $5}" $4 $(outcome $code) "$result"
}

variant adhoc-app-kennung - dev.seunig.FactorVPN abgewiesen
variant team-fremde-kennung "$identity" dev.seunig.FactorVPN.probe abgewiesen
probe=probe-alt variant team-anderer-build "$identity" dev.seunig.FactorVPN abgewiesen
variant team-app-kennung "$identity" dev.seunig.FactorVPN angenommen
for mode in oversized oversized-secrets; do
  code=0; result=$($out/team-app-kennung $mode) || code=$?
  report "team-app-kennung $mode" angenommen $(outcome $code) "$result"
done

if (( foreign )); then
  # "nobody" cannot read this home folder; the probe runs from a temporary copy.
  dir=$(mktemp -d /tmp/factorvpn-probe.XXXXXX)
  trap 'rm -rf $dir' EXIT
  cp $out/team-app-kennung $dir/probe
  chmod 755 $dir $dir/probe
  for mode in ping status foreign-copy; do
    code=0; result=$(sudo -u nobody $dir/probe $mode) || code=$?
    report "fremder Benutzer $mode" angenommen $(outcome $code) "$result"
  done
fi

(( failures == 0 )) && print "Alle Fälle wie erwartet." || { print "$failures Fall/Fälle abweichend."; exit 1; }
