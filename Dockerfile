FROM --platform=$BUILDPLATFORM docker.io/library/golang:1.27-alpine AS h2c-shipper
WORKDIR /src/h2c-shipper
COPY h2c-shipper/go.mod h2c-shipper/go.sum ./
RUN go mod download
COPY configs/http_custom.lua /src/configs/
COPY h2c-shipper .
RUN go vet ./... && go test ./...
ARG TARGETOS TARGETARCH
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -ldflags="-s -w" -o /h2c-shipper .

FROM docker.io/jasonish/suricata:7.0.16 AS prod
# Do not `dnf -y update` here: it pulls whatever dpdk is newest in the
# AlmaLinux/EPEL repos at build time, which can bump the dpdk SONAME (e.g.
# 25 -> 26) and break the precompiled suricata binary in the base image,
# which is linked against the dpdk version it shipped with.
RUN dnf -y install --nobest --setopt=install_weak_deps=False \
    python3-dnf-plugin-versionlock nss nss-softokn lua lua-json lua-socket  && \
    dnf -y versionlock dpdk dpdk-devel && \
    dnf -y update --nobest --setopt=install_weak_deps=False && \
    dnf -y clean all && \
    rm -rf /var/cache/dnf/*
COPY configs/suricata.yaml /etc/suricata/suricata.yaml
COPY configs/http_custom.lua /etc/suricata/http_custom.lua
# h2c (cleartext HTTP/2) transactions: EVE -> h2c-shipper -> syslog, see entrypoint.sh.
# The empty h2c.rules keeps a run without entrypoint.sh (tests) from missing its rule file.
COPY --from=h2c-shipper /h2c-shipper /usr/local/bin/h2c-shipper
COPY --chmod=755 configs/entrypoint.sh /usr/local/bin/sensor-entrypoint.sh
RUN mkdir -p /etc/suricata/rules && touch /etc/suricata/rules/h2c.rules
ENTRYPOINT ["/usr/local/bin/sensor-entrypoint.sh"]

FROM prod AS dev
COPY tests /tests
WORKDIR /tests