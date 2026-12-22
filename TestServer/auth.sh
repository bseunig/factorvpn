#!/bin/sh
# auth-user-pass-verify via-file: checks user, base password and a TOTP code within one period.
# Logs only the result, never the password or code.
. /run/factorvpn/auth.env
SECRET=JBSWY3DPEHPK3PXP
USER_NAME=test
BASE_PASSWORD=factorvpn-test
log() { echo "FACTORVPN-AUTH $* session_state=${session_state:-none}" >&2; }

user=$(sed -n 1p "$1")
pass=$(sed -n 2p "$1")
[ "$user" = "$USER_NAME" ] || { log result=reject reason=user; exit 1; }
[ ${#pass} -gt 6 ] || { log result=reject reason=format; exit 1; }

if [ "$ORDER" = password-only ]; then
  [ "$pass" = "$BASE_PASSWORD" ] || { log result=reject reason=password; exit 1; }
  log result=ok kind=password order=$ORDER
  exit 0
fi

if [ "$ORDER" = static-challenge ]; then
  # Static challenge: "SCRV1:<base64 password>:<base64 response>"; the response is the code.
  case $pass in SCRV1:*:*) ;; *) log result=reject reason=format; exit 1 ;; esac
  rest=${pass#SCRV1:}
  base=$(printf '%s' "${rest%%:*}" | base64 -d 2>/dev/null)
  code=$(printf '%s' "${rest#*:}" | base64 -d 2>/dev/null)
elif [ "$ORDER" = code-password ]; then
  rest=${pass#??????}; code=${pass%"$rest"}; base=$rest
else
  rest=${pass%??????}; code=${pass#"$rest"}; base=$rest
fi
[ "$base" = "$BASE_PASSWORD" ] || { log result=reject reason=password; exit 1; }

# Set by the tests to reject renegotiations of a running session.
[ -e /run/factorvpn/reject ] && { log result=reject reason=forced; exit 1; }

now=$(date +%s)
counter=$((now / 30 - 1))
for c in $(oathtool --totp -b -N "@$((now - 30))" -w 2 "$SECRET"); do
  if [ "$c" = "$code" ]; then
    if [ "$REJECT_REUSED" = 1 ]; then
      if grep -qx "$counter" /run/factorvpn/used 2>/dev/null; then
        log result=reject reason=reused; exit 1
      fi
      echo "$counter" >> /run/factorvpn/used
    fi
    log result=ok kind=code order=$ORDER
    exit 0
  fi
  counter=$((counter + 1))
done
log result=reject reason=code
exit 1
