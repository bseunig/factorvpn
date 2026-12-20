# Test server for FactorVPN: current OpenVPN 2.7 built from the pinned release tarball.
FROM alpine:3.23@sha256:469c9ea410b9215eaee7976ba6c0639039b444be8e5d638f7abbada189971eb2 AS build
ARG OPENVPN_VERSION=2.7.10
ARG OPENVPN_SHA256=0584613ade97a5ab67bf3e7b99feaaf6a70d50f8a2600a66cc32ed2458d64d63
RUN apk add --no-cache build-base linux-headers openssl-dev libcap-ng-dev curl
RUN curl -fsSL -o /tmp/openvpn.tar.gz https://swupdate.openvpn.org/community/releases/openvpn-${OPENVPN_VERSION}.tar.gz \
 && echo "${OPENVPN_SHA256}  /tmp/openvpn.tar.gz" | sha256sum -c - \
 && tar -xzf /tmp/openvpn.tar.gz -C /tmp \
 && cd /tmp/openvpn-${OPENVPN_VERSION} \
 && ./configure --prefix=/usr --disable-lzo --disable-lz4 --disable-plugin-auth-pam --disable-dco \
 && make -j"$(nproc)" && make install-strip DESTDIR=/out

FROM alpine:3.23@sha256:469c9ea410b9215eaee7976ba6c0639039b444be8e5d638f7abbada189971eb2
RUN apk add --no-cache openssl libcap-ng oath-toolkit-oathtool iproute2 dnsmasq tcpdump busybox-extras
COPY --from=build /out/usr/sbin/openvpn /usr/sbin/openvpn
COPY entrypoint.sh auth.sh /etc/openvpn/
RUN chmod 0755 /etc/openvpn/entrypoint.sh /etc/openvpn/auth.sh
ENTRYPOINT ["/etc/openvpn/entrypoint.sh"]
