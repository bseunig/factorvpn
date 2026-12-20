#!/bin/sh
# Starts one test server variant (SPEC 11). Throwaway PKI and client profiles go to /pki,
# which run.sh mounts from TestServer/pki (ignored by git).
set -eu
VARIANT=${1:-1}
PKI=/pki
RUN=/run/factorvpn
mkdir -p "$PKI/profiles" "$RUN"

if [ ! -f "$PKI/server.crt" ]; then
  cd "$PKI"
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -sha256 -nodes -days 3650 \
    -subj "/CN=FactorVPN Test CA" -keyout ca.key -out ca.crt 2>/dev/null
  openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -sha256 -nodes \
    -subj "/CN=factorvpn-testserver" -keyout server.key -out server.csr 2>/dev/null
  printf 'basicConstraints=CA:FALSE\nkeyUsage=digitalSignature\nextendedKeyUsage=serverAuth\n' > server.ext
  openssl x509 -req -in server.csr -CA ca.crt -CAkey ca.key -CAcreateserial -sha256 -days 3650 \
    -extfile server.ext -out server.crt 2>/dev/null
  openvpn --genkey tls-crypt-v2-server tc2-server.key
  openvpn --tls-crypt-v2 tc2-server.key --genkey tls-crypt-v2-client tc2-client.key
  openvpn --genkey secret static.key
  rm -f server.csr server.ext ca.srl
  chmod 600 *.key
fi

profile() { # name proto port extra
  {
    printf 'client\ndev tun\nproto %s\nremote 127.0.0.1 %s\nnobind\nauth-user-pass\n' "$2" "$3"
    printf 'remote-cert-tls server\nverify-x509-name factorvpn-testserver name\nverb 3\n'
    printf '%b' "$4"
    printf '<ca>\n%s\n</ca>\n' "$(cat "$PKI/ca.crt")"
  } > "$PKI/profiles/$1.ovpn"
}
profile udp udp 1194 ''
profile udp-nocache udp 1194 'auth-nocache\n'
profile udp-cbc udp 1194 'data-ciphers AES-256-CBC\nauth SHA256\n'
profile tcp-tc2 tcp 1195 "<tls-crypt-v2>\n$(cat "$PKI/tc2-client.key")\n</tls-crypt-v2>\n"
profile reject-bf-cbc udp 1194 'cipher BF-CBC\ndata-ciphers BF-CBC\n'
{
  printf 'dev tun\nremote 127.0.0.1 1194\nifconfig 10.9.0.2 10.9.0.1\n'
  printf '<secret>\n%s\n</secret>\n' "$(cat "$PKI/static.key")"
} > "$PKI/profiles/reject-secret.ovpn"

ORDER=password-code
REJECT_REUSED=0
PROTO=udp
PORT=1194
EXTRA=
case "$VARIANT" in
  1) ;;
  2) EXTRA='hand-window 20\nauth-gen-token 600\n' ;;
  3) REJECT_REUSED=1 ;;
  4) ORDER=code-password ;;
  5) PROTO=tcp-server; PORT=1195; EXTRA="tls-crypt-v2 $PKI/tc2-server.key\n" ;;
  6) EXTRA='data-ciphers AES-256-CBC\nauth SHA256\n' ;;
  *) echo "Unbekannte Variante $VARIANT" >&2; exit 1 ;;
esac
printf 'ORDER=%s\nREJECT_REUSED=%s\n' "$ORDER" "$REJECT_REUSED" > "$RUN/auth.env"
rm -f "$RUN/used"

{
  printf 'port %s\nproto %s\ndev tun\ntopology subnet\nserver 10.8.0.0 255.255.255.0\n' "$PORT" "$PROTO"
  printf 'ca %s/ca.crt\ncert %s/server.crt\nkey %s/server.key\ndh none\n' "$PKI" "$PKI" "$PKI"
  printf 'tls-version-min 1.2\nverify-client-cert none\nusername-as-common-name\n'
  printf 'script-security 2\nauth-user-pass-verify /etc/openvpn/auth.sh via-file\ntmp-dir %s\n' "$RUN"
  printf 'keepalive 5 20\nreneg-sec 70 70\nverb 3\n'
  printf '%b' "$EXTRA"
} > "$RUN/server.conf"

echo "FactorVPN-Testserver Variante $VARIANT ($(openvpn --version | head -1 | cut -d' ' -f1-2))"
exec openvpn --config "$RUN/server.conf"
