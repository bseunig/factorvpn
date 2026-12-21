#!/bin/zsh
# Builds, notarizes and publishes a Developer ID release of FactorVPN (SPEC section 12).
#
#   Release/release.sh [--version 1.0.1] [--test] [--install]
#       archive, Developer ID export, verification, DMG, notarization, Gatekeeper check, signed appcast.
#       --test     signs with the throwaway update key in build/release/test-key instead of the real
#                  one; such a build can never be published
#       --install  puts the DMG into ~/Downloads with the quarantine attribute a browser sets, and
#                  opens it. Drag the app to Applications in Finder: apps copied by a script get
#                  translocated and cannot activate the extension.
#   Release/release.sh --publish <Build>
#       shows what would be published, asks, then creates the GitHub release and after that the appcast.
#
# Xcode 27 exports Network Extension system extensions with the
# `packet-tunnel-provider-systemextension` entitlement (forum thread 737894, fixed in 27.0b1) and
# re-signs Sparkle's helpers. The script verifies both instead of trusting it.
#
# Environment: BUILD_NUMBER (default: Unix time), NOTARY_PROFILE (default FactorVPN-Notary)

set -euo pipefail

readonly TEAM_ID=V9PYQ4Z4R8
readonly APP_NAME=FactorVPN
readonly EXT_ID=dev.seunig.FactorVPN.Tunnel
readonly ROOT=${0:A:h:h}
readonly BUILD_NUMBER=${BUILD_NUMBER:-$(date +%s)}
readonly NOTARY_PROFILE=${NOTARY_PROFILE:-FactorVPN-Notary}
readonly OUT=$ROOT/build/release/${publish_build:-$BUILD_NUMBER}
readonly APP=$OUT/export/$APP_NAME.app
readonly EXT=$APP/Contents/Library/SystemExtensions/$EXT_ID.systemextension

readonly REPO=bseunig/factorvpn
readonly SPARKLE_ACCOUNT=FactorVPN

install_after=false test_build=false publish_build= version=
while (( $# )); do
  case $1 in
    --install) install_after=true ;;
    --test) test_build=true ;;
    --version) version=${2:?Version fehlt}; shift ;;
    --publish) publish_build=${2:?Build fehlt}; shift ;;
    *) print -u2 "Unbekannt: $1"; exit 2 ;;
  esac
  shift
done

step() { print -P "\n%B==> $*%b"; }
fail() { print -u2 "FEHLER: $*"; exit 1; }

mountpoint=""
cleanup() { [[ -n $mountpoint ]] && hdiutil detach -quiet "$mountpoint" 2>/dev/null || true; }
trap cleanup EXIT

readonly PACKAGES=$ROOT/build/release/packages
readonly SPARKLE_BIN=$PACKAGES/artifacts/sparkle/Sparkle/bin
readonly FEED_HOST=$(sed -nE 's/^SPARKLE_FEED_HOST = //p' "$ROOT/Config/Base.xcconfig")
readonly TEST_KEY=$ROOT/build/release/test-key

# Signs the DMG and writes a feed with exactly this one version. A fresh feed per release keeps the
# download addresses of older GitHub releases out of the way.
make_appcast() { # folder dmg url-prefix key-arguments…
  local folder=$1 dmg=$2 prefix=$3; shift 3
  rm -rf "$folder" && mkdir -p "$folder"
  cp -c "$dmg" "$folder/"
  local notes=$ROOT/Release/notes/$(marketing_version).md
  [[ -f $notes ]] && cp "$notes" "$folder/${${dmg:t}%.dmg}.md"
  "$SPARKLE_BIN/generate_appcast" "$@" --embed-release-notes --maximum-deltas 0 \
    --link "https://github.com/$REPO" --download-url-prefix "$prefix" "$folder" >"$OUT/appcast.log" 2>&1 \
    || { cat "$OUT/appcast.log"; fail "generate_appcast fehlgeschlagen"; }
  local feed=$folder/appcast.xml
  grep -q "<sparkle:bundleIdentifier>dev.seunig.FactorVPN</sparkle:bundleIdentifier>" "$feed" || fail "Appcast ohne Bundle-ID"
  [[ $(xmllint --xpath 'count(//item)' "$feed") == 1 ]] || fail "Appcast enthält nicht genau eine Version"
  "$SPARKLE_BIN/sign_update" "$@" --verify "$feed" || fail "Signatur des Appcasts ungültig"
  local signature=$(xmllint --xpath 'string(//enclosure/@*[local-name()="edSignature"])' "$feed")
  "$SPARKLE_BIN/sign_update" "$@" --verify "$dmg" "$signature" || fail "Signatur des DMG ungültig"
  rm -f "$folder/${dmg:t}"
}
marketing_version() { plutil -extract CFBundleShortVersionString raw -o - "$APP/Contents/Info.plist"; }

if [[ -n $publish_build ]]; then
  source "$ROOT/Release/publish.zsh"
  exit 0
fi

step "Voraussetzungen prüfen"
identity=$(security find-identity -v -p codesigning | sed -nE "s/.*\"(Developer ID Application: .*\($TEAM_ID\))\"/\1/p" | head -1)
[[ -n $identity ]] || fail "Kein Zertifikat „Developer ID Application“ für Team $TEAM_ID. Xcode > Einstellungen > Accounts > Zertifikate verwalten > + > Developer ID Application."
xcrun notarytool history --keychain-profile "$NOTARY_PROFILE" >/dev/null 2>&1 \
  || fail "Notar-Profil „$NOTARY_PROFILE“ fehlt. Einmalig: xcrun notarytool store-credentials \"$NOTARY_PROFILE\""
[[ -z $(git -C "$ROOT" status --porcelain) ]] || print "Warnung: Arbeitskopie enthält nicht committete Änderungen."
xcodebuild -resolvePackageDependencies -project "$ROOT/$APP_NAME.xcodeproj" -scheme "$APP_NAME" \
  -clonedSourcePackagesDirPath "$PACKAGES" -onlyUsePackageVersionsFromResolvedFile >/dev/null 2>&1 \
  || fail "Sparkle ließ sich nicht laden"
if $test_build; then
  mkdir -p "$ROOT/build/release"
  [[ -f $TEST_KEY ]] || (umask 077; openssl rand -base64 32 >"$TEST_KEY")
  key_args=(--ed-key-file "$TEST_KEY")
  public_key=$(xcrun swift -e 'import CryptoKit; import Foundation
let seed = Data(base64Encoded: try! String(contentsOfFile: CommandLine.arguments[1], encoding: .utf8).trimmingCharacters(in: .whitespacesAndNewlines))!
print(try! Curve25519.Signing.PrivateKey(rawRepresentation: seed).publicKey.rawRepresentation.base64EncodedString())' "$TEST_KEY")
else
  key_args=(--account "$SPARKLE_ACCOUNT")
  public_key=$(sed -nE 's/^SPARKLE_PUBLIC_KEY = ?//p' "$ROOT/Config/Base.xcconfig")
  [[ -n $public_key ]] || fail "SPARKLE_PUBLIC_KEY fehlt in Config/Base.xcconfig. Einmalig: $SPARKLE_BIN/generate_keys --account $SPARKLE_ACCOUNT"
  [[ $("$SPARKLE_BIN/generate_keys" --account "$SPARKLE_ACCOUNT" -p) == "$public_key" ]] \
    || fail "Der Sparkle-Schlüssel im Schlüsselbund passt nicht zu SPARKLE_PUBLIC_KEY"
fi
print "Identität: $identity"
print "Build:     $BUILD_NUMBER"
mkdir -p "$OUT"

step "Archiv erstellen"
xcodebuild -project "$ROOT/$APP_NAME.xcodeproj" -scheme "$APP_NAME" -configuration Release \
  -destination 'generic/platform=macOS' -archivePath "$OUT/$APP_NAME.xcarchive" \
  -clonedSourcePackagesDirPath "$PACKAGES" -onlyUsePackageVersionsFromResolvedFile \
  -allowProvisioningUpdates CURRENT_PROJECT_VERSION="$BUILD_NUMBER" SPARKLE_PUBLIC_KEY="$public_key" \
  ${version:+MARKETING_VERSION=$version} \
  archive >"$OUT/archive.log" 2>&1 || { tail -30 "$OUT/archive.log"; fail "Archiv fehlgeschlagen, siehe $OUT/archive.log"; }

# The app has network access itself; an unused helper outside its sandbox would only add attack surface.
step "Sparkle: Downloader-Dienst entfernen"
archived=$OUT/$APP_NAME.xcarchive/Products/Applications/$APP_NAME.app
framework=$archived/Contents/Frameworks/Sparkle.framework
[[ -d $framework/Versions/B/XPCServices/Downloader.xpc ]] || fail "Downloader.xpc nicht gefunden; Aufbau von Sparkle geändert?"
rm -rf "$framework/Versions/B/XPCServices/Downloader.xpc"
development=$(codesign -dvv "$archived" 2>&1 | sed -n 's/^Authority=\(Apple Development: .*\)/\1/p' | head -1)
codesign -f -s "$development" --preserve-metadata=identifier,entitlements,flags "$framework"
codesign -f -s "$development" --preserve-metadata=identifier,entitlements,flags "$archived"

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
sparkle=$APP/Contents/Frameworks/Sparkle.framework
for part in Versions/B/XPCServices/Installer.xpc Versions/B/Autoupdate Versions/B/Updater.app ""; do
  info=$(codesign -dvv "$sparkle/$part" 2>&1)
  [[ $info == *"Authority=Developer ID Application: "*"($TEAM_ID)"* && $info == *"Timestamp="* && $info == *"(runtime)"* ]] \
    || fail "Sparkle.framework/$part: nicht mit Developer ID, Zeitstempel und Hardened Runtime signiert"
  codesign -d --entitlements - --xml "$sparkle/$part" 2>/dev/null | grep -q get-task-allow \
    && fail "Sparkle.framework/$part: get-task-allow ist enthalten"
done
[[ ! -e $sparkle/Versions/B/XPCServices/Downloader.xpc ]] || fail "Downloader.xpc ist noch enthalten"
[[ $(plutil -extract SUPublicEDKey raw -o - "$APP/Contents/Info.plist") == "$public_key" ]] || fail "Falscher Update-Schlüssel in der App"
[[ $(plutil -extract SUFeedURL raw -o - "$APP/Contents/Info.plist") == "https://$FEED_HOST/appcast.xml" ]] || fail "Falsche Feed-Adresse in der App"
print "OK  Sparkle"
codesign --verify --strict --deep "$APP" || fail "Signaturprüfung fehlgeschlagen"

step "DMG bauen und signieren"
readonly DMG=$OUT/$APP_NAME-$(marketing_version).dmg
staging=$OUT/dmg
rm -rf "$staging" && mkdir -p "$staging"
ditto "$APP" "$staging/$APP_NAME.app"
ln -s /Applications "$staging/Applications"
hdiutil create -quiet -volname "$APP_NAME" -srcfolder "$staging" -fs APFS -format ULFO -ov "$DMG"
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

hdiutil detach -quiet "$mountpoint"; mountpoint=""

step "Appcast"
if $test_build; then
  touch "$OUT/TESTBUILD"
  make_appcast "$OUT/feed" "$DMG" "https://$FEED_HOST/" "${key_args[@]}"
else
  make_appcast "$OUT/feed" "$DMG" "https://github.com/$REPO/releases/download/v$(marketing_version)/" "${key_args[@]}"
fi
print "OK  signiert und geprüft"

if $install_after; then
  step "Wie ein Download bereitstellen"
  download=~/Downloads/${DMG:t}
  cp "$DMG" "$download"
  xattr -w com.apple.quarantine "0083;$(printf '%x' $(date +%s));Safari;" "$download"
  open "$download"
  print "Im Finder FactorVPN auf Applications ziehen, DMG auswerfen, dann FactorVPN aus Programme öffnen."
fi

step "Zusammenfassung"
print "Version:    $(marketing_version)"
print "Build:      $BUILD_NUMBER"
print "DMG:        $DMG"
print "SHA-256:    $(shasum -a 256 "$DMG" | cut -d' ' -f1)"
print "Notar-ID:   $notary_id"
print "Commit:     $(git -C "$ROOT" rev-parse --short HEAD)$([[ -z $(git -C "$ROOT" status --porcelain) ]] || print " + nicht committete Änderungen")"
if $test_build; then
  print "Testfassung mit Wegwerf-Schlüssel; lässt sich nicht veröffentlichen."
else
  git -C "$ROOT" rev-parse HEAD >"$OUT/commit"
  [[ -z $(git -C "$ROOT" status --porcelain) ]] || touch "$OUT/DIRTY"
  print "Veröffentlichen: Release/release.sh --publish $BUILD_NUMBER"
fi
