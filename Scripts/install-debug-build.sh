#!/bin/zsh
# Copies the Debug build to /Applications; system extensions can only be activated from
# there. Runs as pre-action of the scheme's Run action (not on Xcode's automatic
# background builds), or by hand after a command-line build.
set -euo pipefail
root=${0:A:h:h}
[[ ${CONFIGURATION:-Debug} == Debug ]] || exit 0
src=${BUILT_PRODUCTS_DIR:-$root/build/DerivedData/Build/Products/Debug}/FactorVPN.app
[[ -d $src ]] || { print -u2 "Kein Build unter $src"; exit 1; }
dst=/Applications/FactorVPN.app
if pgrep -qf "^$dst/Contents/MacOS/FactorVPN"; then
  print -u2 "FactorVPN läuft noch aus /Applications. Bitte zuerst beenden."
  exit 1
fi
rm -rf $dst
ditto $src $dst
print "Installiert: $dst (Build $(plutil -extract CFBundleVersion raw $dst/Contents/Info.plist))"
