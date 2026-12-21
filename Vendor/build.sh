#!/bin/zsh
# Builds the OpenVPN 3 Core dependencies for arm64 / macOS 27 into Vendor/build.
# Every download is pinned by version and SHA-256. Run again after changing a pin.
set -euo pipefail

OPENSSL_VERSION=3.5.10
OPENSSL_SHA256=809c73022dfbda5dc7c6c6908cb838d59cbbace61c02f4e6b5cbf0b3c456ca03
# asio stays at the version the Core's asio patches are written for (deps/lib-versions).
ASIO_VERSION=asio-1-24-0
ASIO_SHA256=cbcaaba0f66722787b1a7c33afe1befb3a012b5af3ad7da7ff0f6b8c9b7a8a5b
CORE_TAG=release/3.11.8
CORE_COMMIT=4f3bdef73245d4ee9e8216c5d65baccc9568f6ef
DEPLOYMENT_TARGET=27.0

vendor=${0:A:h}
out=$vendor/build
dl=$out/downloads
work=$out/work
stamp_file=$out/stamp
stamp="openssl=$OPENSSL_VERSION asio=$ASIO_VERSION core=$CORE_COMMIT target=$DEPLOYMENT_TARGET patches=$(cat $vendor/patches/*.patch | shasum -a 256 | cut -c1-16)"

# The core sits on a system header path, and Xcode does not track changes there. A define
# derived from the stamp changes the compiler flags, so every bridge file is compiled again.
write_core_stamp() {
  print -r -- "OPENVPN_CORE_STAMP = $(print -rn -- $stamp | shasum -a 256 | cut -c1-16)" > $out/core-stamp.xcconfig
}

if [[ -f $stamp_file && $(<$stamp_file) == $stamp && ${1:-} != --force ]]; then
  write_core_stamp
  print "Vendor/build ist aktuell ($stamp)."
  exit 0
fi

fetch() {
  local url=$1 file=$2 sha=$3
  if [[ ! -f $dl/$file ]]; then
    print "Lade $file"
    curl -fsSL --proto '=https' -o $dl/$file.part $url
    mv $dl/$file.part $dl/$file
  fi
  local actual=$(shasum -a 256 $dl/$file | cut -d' ' -f1)
  if [[ $actual != $sha ]]; then
    rm -f $dl/$file
    print -u2 "FEHLER: SHA-256 von $file ist $actual, erwartet $sha"
    exit 1
  fi
}

mkdir -p $dl
rm -rf $work $out/openssl $out/asio $out/openvpn3 $stamp_file
mkdir -p $work

# --- OpenVPN 3 Core: clean copy of the pinned commit plus our patches ---
core_head=$(git -C $vendor/openvpn3 rev-parse HEAD 2>/dev/null || true)
if [[ $core_head != $CORE_COMMIT ]]; then
  print -u2 "FEHLER: Vendor/openvpn3 steht auf '${core_head:-nichts}', erwartet $CORE_TAG ($CORE_COMMIT)."
  print -u2 "        git submodule update --init Vendor/openvpn3"
  exit 1
fi
mkdir -p $out/openvpn3
git -C $vendor/openvpn3 archive $CORE_COMMIT | tar -x -C $out/openvpn3
# patch(1), not git apply: inside this repository git apply silently skips foreign paths.
apply_patch() {
  local dir=$1 p=$2
  (cd $dir && patch -p1 --forward --batch --silent --no-backup-if-mismatch < $p) \
    || { print -u2 "FEHLER: ${p:t} passt nicht auf $dir"; exit 1; }
}
for p in $vendor/patches/*.patch; do
  print "Patch ${p:t}"
  apply_patch $out/openvpn3 $p
done
grep -q responseProvider $out/openvpn3/client/ovpncli.hpp || { print -u2 "FEHLER: otp-hook.patch fehlt"; exit 1; }

# --- asio (header-only) with the Core's patches ---
fetch https://github.com/chriskohlhoff/asio/archive/$ASIO_VERSION.tar.gz $ASIO_VERSION.tar.gz $ASIO_SHA256
tar -xzf $dl/$ASIO_VERSION.tar.gz -C $work
asio_src=$work/asio-$ASIO_VERSION
for p in $out/openvpn3/deps/asio/patches/*.patch; do
  apply_patch $asio_src $p
done
grep -rq async_connect_post_open $asio_src/asio/include || { print -u2 "FEHLER: asio-Patches fehlen"; exit 1; }
mkdir -p $out/asio
cp -R $asio_src/asio/include $out/asio/

# --- OpenSSL, static, only what the Core needs ---
fetch https://github.com/openssl/openssl/releases/download/openssl-$OPENSSL_VERSION/openssl-$OPENSSL_VERSION.tar.gz \
  openssl-$OPENSSL_VERSION.tar.gz $OPENSSL_SHA256
tar -xzf $dl/openssl-$OPENSSL_VERSION.tar.gz -C $work
(
  cd $work/openssl-$OPENSSL_VERSION
  export CC="$(xcrun -f clang)" SDKROOT="$(xcrun --sdk macosx --show-sdk-path)" MACOSX_DEPLOYMENT_TARGET=$DEPLOYMENT_TARGET
  export SOURCE_DATE_EPOCH=$(git -C $vendor/openvpn3 log -1 --format=%ct)
  # openssldir points nowhere: the extension runs as root and must not read an openssl.cnf
  # from a location others could write to.
  ./Configure darwin64-arm64-cc \
    --prefix=$out/openssl --openssldir=/dev/null --libdir=lib \
    no-shared no-module no-engine no-legacy no-tests no-docs no-apps no-comp \
    no-ssl3 no-dtls no-srp no-quic \
    -mmacosx-version-min=$DEPLOYMENT_TARGET -fstack-protector-strong >$work/openssl-configure.log
  make -j$(sysctl -n hw.ncpu) build_libs >$work/openssl-build.log 2>&1 \
    || { tail -40 $work/openssl-build.log; exit 1; }
  make install_dev >$work/openssl-install.log 2>&1
)
for lib in libssl.a libcrypto.a; do
  lipo -archs $out/openssl/lib/$lib | grep -qx arm64 || { print -u2 "FEHLER: $lib ist nicht arm64"; exit 1; }
done

rm -rf $work
print -r -- $stamp > $stamp_file
write_core_stamp
print "Fertig: $out ($stamp)"
