#!/bin/zsh
# Builds a notarized Developer ID release of FactorVPN (SPEC section 12.1).
#
# Stage 1 version: archive, Developer ID export through Xcode, verification, DMG,
# notarization, stapling, Gatekeeper check. Appcast and publishing follow in stage 7.
#
# Xcode 27 exports Network Extension system extensions with the
# `packet-tunnel-provider-systemextension` entitlement (forum thread 737894, fixed in
# 27.0b1). The script verifies that instead of trusting it, and stops if it is wrong.
#
# Usage: Release/release.sh [--install]
#   --install  afterwards puts the DMG into ~/Downloads with the quarantine attribute
#              a browser sets, and opens it. Drag the app to Applications in Finder:
#              apps copied by a script get translocated and cannot activate the extension.
# Environment: BUILD_NUMBER (default: Unix time), NOTARY_PROFILE (default FactorVPN-Notary)

set -euo pipefail

readonly TEAM_ID=V9PYQ4Z4R8
readonly APP_NAME=FactorVPN
readonly EXT_ID=dev.seunig.FactorVPN.Tunnel
readonly ROOT=${0:A:h:h}
readonly BUILD_NUMBER=${BUILD_NUMBER:-$(date +%s)}
readonly NOTARY_PROFILE=${NOTARY_PROFILE:-FactorVPN-Notary}
readonly OUT=$ROOT/build/release/$BUILD_NUMBER

install_after=false
[[ ${1:-} == --install ]] && install_after=true

step() { print -P "\n%B==> $*%b"; }
fail() { print -u2 "FEHLER: $*"; exit 1; }

mountpoint=""
cleanup() { [[ -n $mountpoint ]] && hdiutil detach -quiet "$mountpoint" 2>/dev/null || true; }
trap cleanup EXIT

step "Voraussetzungen prüfen"
identity=$(security find-identity -v -p codesigning | sed -nE "s/.*\"(Developer ID Application: .*\($TEAM_ID\))\"/\1/p" | head -1)
[[ -n $identity ]] || fail "Kein Zertifikat „Developer ID Application“ für Team $TEAM_ID. Xcode > Einstellungen > Accounts > Zertifikate verwalten > + > Developer ID Application."
xcrun notarytool history --keychain-profile "$NOTARY_PROFILE" >/dev/null 2>&1 \
  || fail "Notar-Profil „$NOTARY_PROFILE“ fehlt. Einmalig: xcrun notarytool store-credentials \"$NOTARY_PROFILE\""
[[ -z $(git -C "$ROOT" status --porcelain) ]] || print "Warnung: Arbeitskopie enthält nicht committete Änderungen."
print "Identität: $identity"
print "Build:     $BUILD_NUMBER"
mkdir -p "$OUT"

step "Archiv erstellen"
xcodebuild -project "$ROOT/$APP_NAME.xcodeproj" -scheme "$APP_NAME" -configuration Release \
  -destination 'generic/platform=macOS' -archivePath "$OUT/$APP_NAME.xcarchive" \
  -allowProvisioningUpdates CURRENT_PROJECT_VERSION="$BUILD_NUMBER" \
  archive >"$OUT/archive.log" 2>&1 || { tail -30 "$OUT/archive.log"; fail "Archiv fehlgeschlagen, siehe $OUT/archive.log"; }

step "Mit Developer ID exportieren"
cat >"$OUT/ExportOptions.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>method</key><string>developer-id</string>
	<key>signingStyle</key><string>automatic</string>
	<key>teamID</key><string>$TEAM_ID</string>
	<key>destination</key><string>export</string>
</dict>
</plist>
EOF
xcodebuild -exportArchive -archivePath "$OUT/$APP_NAME.xcarchive" -exportPath "$OUT/export" \
  -exportOptionsPlist "$OUT/ExportOptions.plist" -allowProvisioningUpdates \
  >"$OUT/export.log" 2>&1 || { tail -30 "$OUT/export.log"; fail "Export fehlgeschlagen, siehe $OUT/export.log"; }

readonly APP=$OUT/export/$APP_NAME.app
readonly EXT=$APP/Contents/Library/SystemExtensions/$EXT_ID.systemextension

step "Signatur und Entitlements prüfen"
check_bundle() {
  local bundle=$1 label=$2 info
  # PlistBuddy, not plutil -extract: entitlement keys contain dots, which plutil treats as path separators.
  local entitlements=$OUT/entitlements-$label.plist
  codesign -d --entitlements - --xml "$bundle" >"$entitlements" 2>/dev/null
  local ne=$(/usr/libexec/PlistBuddy -c "Print :com.apple.developer.networking.networkextension" "$entitlements" 2>/dev/null | tr -d ' ' | tr '\n' ' ')
  [[ $ne == "Array{ packet-tunnel-provider-systemextension } " ]] \
    || fail "$label: Network-Extension-Entitlement ist „$ne“ statt nur packet-tunnel-provider-systemextension"
  if /usr/libexec/PlistBuddy -c "Print :com.apple.security.get-task-allow" "$entitlements" >/dev/null 2>&1; then
    fail "$label: get-task-allow ist enthalten"
  fi
  info=$(codesign -dvv "$bundle" 2>&1)
  [[ $info == *"Authority=Developer ID Application: "*"($TEAM_ID)"* ]] || fail "$label: nicht mit Developer ID signiert"
  [[ $info == *"Timestamp="* ]] || fail "$label: kein sicherer Zeitstempel"
  [[ $info == *"(runtime)"* ]] || fail "$label: Hardened Runtime fehlt"
  local profile=$bundle/Contents/embedded.provisionprofile
  [[ -f $profile ]] || fail "$label: kein eingebettetes Profil"
  security cms -D -i "$profile" 2>/dev/null | plutil -extract ProvisionsAllDevices raw -o - - 2>/dev/null | grep -qx true \
    || fail "$label: eingebettetes Profil ist kein Developer-ID-Profil"
  print "OK  $label"
}
check_bundle "$EXT" "Extension"
check_bundle "$APP" "App"
codesign --verify --strict --deep "$APP" || fail "Signaturprüfung fehlgeschlagen"

step "DMG bauen und signieren"
readonly DMG=$OUT/$APP_NAME-$BUILD_NUMBER.dmg
staging=$OUT/dmg
rm -rf "$staging" && mkdir -p "$staging"
ditto "$APP" "$staging/$APP_NAME.app"
ln -s /Applications "$staging/Applications"
hdiutil create -quiet -volname "$APP_NAME" -srcfolder "$staging" -fs APFS -format UDZO -ov "$DMG"
codesign -s "$identity" --timestamp "$DMG"

step "Notarisieren (dauert meist einige Minuten)"
xcrun notarytool submit "$DMG" --keychain-profile "$NOTARY_PROFILE" --wait --output-format json >"$OUT/notary.json" \
  || true
notary_status=$(plutil -extract status raw -o - "$OUT/notary.json" 2>/dev/null || print unbekannt)
notary_id=$(plutil -extract id raw -o - "$OUT/notary.json" 2>/dev/null || print "")
if [[ $notary_status != Accepted ]]; then
  [[ -n $notary_id ]] && xcrun notarytool log "$notary_id" --keychain-profile "$NOTARY_PROFILE" || cat "$OUT/notary.json"
  fail "Notarisierung: $notary_status"
fi
print "Angenommen, ID $notary_id"

step "Ticket anheften"
xcrun stapler staple -q "$DMG"
xcrun stapler validate -q "$DMG"

step "Gatekeeper prüfen"
spctl -a -t open --context context:primary-signature -vv "$DMG" 2>&1 | tee "$OUT/spctl-dmg.txt"
grep -q "source=Notarized Developer ID" "$OUT/spctl-dmg.txt" || fail "DMG nicht als notarisiert erkannt"
mountpoint=$(mktemp -d "$OUT/mnt.XXXX")
hdiutil attach -quiet -nobrowse -readonly -mountpoint "$mountpoint" "$DMG"
spctl -a -t exec -vv "$mountpoint/$APP_NAME.app" 2>&1 | tee "$OUT/spctl-app.txt"
grep -q "source=Notarized Developer ID" "$OUT/spctl-app.txt" || fail "App nicht als notarisiert erkannt"

if $install_after; then
  step "Wie ein Download bereitstellen"
  download=~/Downloads/${DMG:t}
  cp "$DMG" "$download"
  xattr -w com.apple.quarantine "0083;$(printf '%x' $(date +%s));Safari;" "$download"
  open "$download"
  print "Im Finder FactorVPN auf Applications ziehen, DMG auswerfen, dann FactorVPN aus Programme öffnen."
fi

step "Zusammenfassung"
marketing=$(plutil -extract CFBundleShortVersionString raw -o - "$APP/Contents/Info.plist")
print "Version:    $marketing"
print "Build:      $BUILD_NUMBER"
print "DMG:        $DMG"
print "SHA-256:    $(shasum -a 256 "$DMG" | cut -d' ' -f1)"
print "Notar-ID:   $notary_id"
print "Veröffentlichen (GitHub Release, Appcast) folgt in Etappe 7."
