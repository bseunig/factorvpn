# Sourced by release.sh --publish. Order matters (SPEC 12.1): first the DMG on GitHub, then the
# appcast, so that no app is ever pointed to a file that does not exist yet.
readonly VERSION=$(marketing_version)
readonly TAG=v$VERSION
readonly DMG=$OUT/$APP_NAME-$VERSION.dmg
readonly FEED=$OUT/feed/appcast.xml
readonly DMG_URL=https://github.com/$REPO/releases/download/$TAG/${DMG:t}
readonly COMMIT=$(cat "$OUT/commit" 2>/dev/null)
readonly NOTES=$ROOT/Release/notes/$VERSION.md

step "Prüfen, was veröffentlicht wird"
[[ ! -e $OUT/TESTBUILD ]] || fail "Testfassung mit Wegwerf-Schlüssel"
[[ ! -e $OUT/DIRTY && -n $COMMIT ]] || fail "Die Fassung entstand aus nicht committeten Änderungen"
[[ -f $DMG && -f $FEED ]] || fail "DMG oder Appcast fehlt unter $OUT"
[[ -f $NOTES ]] || fail "Versionshinweise fehlen: Release/notes/$VERSION.md"
xcrun stapler validate -q "$DMG" || fail "Kein Notar-Ticket am DMG"
"$SPARKLE_BIN/sign_update" --account "$SPARKLE_ACCOUNT" --verify "$FEED" || fail "Signatur des Appcasts ungültig"
[[ $(xmllint --xpath 'string(//enclosure/@url)' "$FEED") == "$DMG_URL" ]] || fail "Appcast zeigt nicht auf $DMG_URL"
[[ $(gh repo view "$REPO" --json visibility --jq .visibility 2>/dev/null) == PUBLIC ]] || fail "$REPO ist nicht öffentlich (MPL 2.0: Quelltext muss bereitstehen)"
gh api "repos/$REPO/commits/$COMMIT" --silent 2>/dev/null || fail "Commit $COMMIT ist noch nicht auf GitHub"
gh release view "$TAG" -R "$REPO" >/dev/null 2>&1 && fail "$TAG gibt es schon"

print "Version:      $VERSION (Build $publish_build)"
print "Commit:       $COMMIT"
print "SHA-256:      $(shasum -a 256 "$DMG" | cut -d' ' -f1)"
print "Release:      https://github.com/$REPO/releases/tag/$TAG"
print "Appcast:      https://$FEED_HOST/appcast.xml"
print "Änderungen:"; sed 's/^/  /' "$NOTES"
print
read "answer?Öffentlich machen? Zum Bestätigen die Versionsnummer eingeben: "
[[ $answer == "$VERSION" ]] || fail "Nicht bestätigt; nichts veröffentlicht"

step "GitHub Release"
gh release create "$TAG" "$DMG" -R "$REPO" --target "$COMMIT" --title "$APP_NAME $VERSION" --notes-file "$NOTES"
download=$(mktemp -d "$OUT/check.XXXX")
curl -fsSL --retry 5 --retry-all-errors -o "$download/${DMG:t}" "$DMG_URL"
cmp "$download/${DMG:t}" "$DMG" || fail "Heruntergeladenes DMG weicht ab; Appcast nicht veröffentlicht"
rm -rf "$download"

step "Appcast"
pages=$(mktemp -d "$OUT/pages.XXXX")
git clone -q --depth 1 --branch gh-pages "https://github.com/$REPO.git" "$pages"
[[ $(cat "$pages/CNAME") == "$FEED_HOST" ]] || fail "CNAME im Zweig gh-pages ist nicht $FEED_HOST"
cp "$FEED" "$pages/appcast.xml"
git -C "$pages" add appcast.xml
git -C "$pages" -c user.name="$(git -C "$ROOT" config user.name)" -c user.email="$(git -C "$ROOT" config user.email)" \
  commit -qm "$APP_NAME $VERSION ($publish_build)"
git -C "$pages" push -q origin gh-pages
rm -rf "$pages"
for _ in {1..30}; do
  if curl -fsS "https://$FEED_HOST/appcast.xml" 2>/dev/null | cmp -s - "$FEED"; then
    print "Veröffentlicht und unter https://$FEED_HOST/appcast.xml geprüft."
    return 0
  fi
  sleep 10
done
fail "Der Appcast ist nach 5 Minuten noch nicht unter https://$FEED_HOST/appcast.xml abrufbar"
