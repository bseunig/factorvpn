#!/bin/zsh
# Stands in for the real feed host inside the test VM (hosts entry and test CA only exist there), so
# the shipped feed address is tested before anything is public.
#   Release/vm/feed-server.sh publish <Build> [tamper-dmg|tamper-feed|wrong-key|wrong-bundle|unsigned]
#   Release/vm/feed-server.sh serve
set -euo pipefail
root=${0:A:h:h:h}
site=$root/build/vm/site
tls=$root/build/vm/tls
host=$(sed -nE 's/^SPARKLE_FEED_HOST = //p' $root/Config/Base.xcconfig)
bin=$root/build/release/packages/artifacts/sparkle/Sparkle/bin

certificates() {
  [[ -f $tls/server.pem ]] && return
  mkdir -p $tls
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -sha256 -nodes -days 365 \
    -subj "/CN=FactorVPN Test-CA (nur VM)" -keyout $tls/ca.key -out $tls/ca.crt 2>/dev/null
  openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -sha256 -nodes -subj "/CN=$host" -keyout $tls/server.key -out $tls/server.csr 2>/dev/null
  print "subjectAltName=DNS:$host\nbasicConstraints=CA:FALSE\nkeyUsage=digitalSignature\nextendedKeyUsage=serverAuth" >$tls/ext
  openssl x509 -req -in $tls/server.csr -CA $tls/ca.crt -CAkey $tls/ca.key -CAcreateserial -sha256 -days 180 -extfile $tls/ext -out $tls/server.crt 2>/dev/null
  cat $tls/server.crt $tls/server.key >$tls/server.pem
  chmod 600 $tls/*.key $tls/server.pem
}

case ${1:-} in
  publish)
    build=$root/build/release/${2:?Build fehlt}
    dmg=($build/FactorVPN-*.dmg)
    key=(--ed-key-file $root/build/release/test-key)
    mkdir -p $site
    cp $dmg[1] $site/
    cp $build/feed/appcast.xml $site/appcast.xml
    file=$site/${dmg[1]:t}
    case ${3:-} in
      "") ;;
      tamper-dmg) # one byte in the middle, same length
        printf '\xff' | dd of=$file bs=1 seek=$(( $(stat -f %z $file) / 2 )) conv=notrunc 2>/dev/null ;;
      tamper-feed) # newer version number, signature unchanged
        sed -i '' -E 's|<title>[0-9.]+</title>|<title>9.9.9</title>|' $site/appcast.xml ;;
      unsigned) perl -0pi -e 's/<!-- sparkle-signatures:.*?-->//s' $site/appcast.xml ;;
      wrong-key) # everything signed consistently, but by someone else
        foreign=$(mktemp); openssl rand -base64 32 >$foreign
        signature=$($bin/sign_update --ed-key-file $foreign -p $file)
        sed -i '' -E "s|edSignature=\"[^\"]*\"|edSignature=\"$signature\"|" $site/appcast.xml
        $bin/sign_update --ed-key-file $foreign $site/appcast.xml; rm -f $foreign ;;
      wrong-bundle) # right key, feed of another app
        sed -i '' 's|<sparkle:bundleIdentifier>[^<]*|<sparkle:bundleIdentifier>dev.seunig.Andere|' $site/appcast.xml
        $bin/sign_update "${key[@]}" $site/appcast.xml ;;
      *) print -u2 "Unbekannte Variante $3"; exit 2 ;;
    esac
    print "Bereit: $(xmllint --xpath 'string(//*[local-name()="version"])' $site/appcast.xml) ${3:-unverändert}" ;;
  serve)
    certificates
    cd $site
    exec /usr/bin/python3 -I -u -c '
import http.server, ssl, sys
class Handler(http.server.SimpleHTTPRequestHandler):
    def end_headers(self):
        self.send_header("Cache-Control", "no-store")
        super().end_headers()
server = http.server.ThreadingHTTPServer(("0.0.0.0", 443), Handler)
context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
context.load_cert_chain(sys.argv[1])
server.socket = context.wrap_socket(server.socket, server_side=True)
print("Server läuft", flush=True)
server.serve_forever()' $tls/server.pem ;;
  *) sed -n '2,6s/^# \{0,1\}//p' $0; exit 2 ;;
esac
