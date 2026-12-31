# syntax=docker/dockerfile:1

# ---------- build ----------
FROM golang:1.21-bookworm AS builder

# go-sqlite3 needs cgo
ENV CGO_ENABLED=1
ENV GOFLAGS=-mod=mod

WORKDIR /src
COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod go mod download
COPY . .
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    go build -trimpath -ldflags="-s -w" -o /out/singport-server main.go

# ---------- runtime ----------
FROM debian:bookworm-slim

# Server core: sing-box 1.14.12, built with with_v2ray_api so the panel can read
# per-inbound traffic counters over the v2ray stats gRPC service. The bundled
# Xray binary is kept only for key generation helpers (x25519) used by
# deploy/provision.py; the panel itself runs sing-box.
ARG XRAY_VERSION=26.3.27
ARG XRAY_SHA256=23cd9af937744d97776ee35ecad4972cf4b2109d1e0fe6be9930467608f7c8ae
ARG SINGBOX_VERSION=1.14.12
ARG SINGBOX_SHA256=ff08829258e656c7fc2df04d19faedd1a6dec8e2c195d176ea0df3b3f9d33203

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates tzdata curl unzip python3 \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /usr/local/singport-server
COPY --from=builder /out/singport-server ./singport-server
COPY deploy/provision.py /usr/local/singport-server/provision.py

# Core archives are vendored (hash verified) so builds and migrations are
# reproducible even when GitHub's release CDN is unreachable.
COPY vendor/xray/Xray-linux-64.zip /tmp/xray.zip
COPY vendor/singbox/sing-box-linux-amd64.gz /tmp/sing-box.gz
RUN set -eux; \
    echo "${XRAY_SHA256}  /tmp/xray.zip" | sha256sum -c -; \
    mkdir -p ./bin; \
    unzip -q /tmp/xray.zip -d ./bin; \
    mv ./bin/xray ./bin/xray-linux-amd64; \
    rm -f /tmp/xray.zip; \
    echo "${SINGBOX_SHA256}  /tmp/sing-box.gz" | sha256sum -c -; \
    gunzip -c /tmp/sing-box.gz > ./bin/sing-box; \
    rm -f /tmp/sing-box.gz; \
    chmod 755 ./singport-server ./bin/xray-linux-amd64 ./bin/sing-box ./provision.py; \
    ./bin/sing-box version; \
    mkdir -p /etc/singport-server && chmod 700 /etc/singport-server

ENV TZ=Asia/Shanghai \
    SINGPORT_LOG_LEVEL=info

VOLUME ["/etc/singport-server"]

# panel port and typical inbound ports (informational only with host networking)
EXPOSE 4433 8443 3389 3389/udp

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
    CMD curl -s -o /dev/null "http://127.0.0.1:${SINGPORT_HEALTHCHECK_PORT:-4433}/" || exit 1

STOPSIGNAL SIGTERM
CMD ["./singport-server"]
