# Optional Docker route. scripts/build.ps1 builds and verifies the static binaries.
# No base image download and no mutable latest tag.
FROM scratch
ARG TARGETARCH
# TARGETARCH must match build/ (armv5, armv7, arm64 or amd64).
ADD build/${TARGETARCH}/busybox-rootfs.tar /
COPY --chmod=755 build/${TARGETARCH}/axvpn /bin/axvpn
COPY --chmod=755 build/${TARGETARCH}/sing-box /bin/sing-box
COPY --chmod=755 build/${TARGETARCH}/xray /bin/xray
COPY vendor/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY LICENSE /licenses/AxVPN-LICENSE
COPY vendor/GPL-3.0.txt vendor/sing-box-LICENSE vendor/xray-LICENSE versions.lock.json /licenses/
ENV PATH=/bin SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt AXVPN_RUNTIME=/run/axvpn AXVPN_DATA=/data
EXPOSE 7070/tcp
ENTRYPOINT ["/bin/axvpn"]
