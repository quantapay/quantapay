# Multi-stage static build for OCI Always Free (linux/arm64 Ampere A1 & linux/amd64)
FROM --platform=$BUILDPLATFORM golang:1.27-bookworm AS builder
ARG TARGETOS=linux
ARG TARGETARCH=arm64

WORKDIR /src
COPY go.mod ./
COPY pkg ./pkg
COPY cmd ./cmd

RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} \
    go build -trimpath -ldflags="-s -w" -o /out/pqpayd ./cmd/pqpayd && \
    CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} \
    go build -trimpath -ldflags="-s -w" -o /out/pqpay ./cmd/pqpay

FROM debian:bookworm-slim
RUN useradd -r -u 10001 -m -d /var/lib/pqpay -s /usr/sbin/nologin pqpay && \
    mkdir -p /var/lib/pqpay && chown -R pqpay:pqpay /var/lib/pqpay

COPY --from=builder /out/pqpayd /usr/local/bin/pqpayd
COPY --from=builder /out/pqpay /usr/local/bin/pqpay

USER pqpay
WORKDIR /var/lib/pqpay
VOLUME ["/var/lib/pqpay"]

# 9000: PQ TLS 1.3 P2P (X25519MLKEM768 / SecP384r1MLKEM1024 + Dandelion++)
# 8080: Embedded Web Explorer, ZK Wallet UI & JSON-RPC
EXPOSE 9000 8080

ENTRYPOINT ["/usr/local/bin/pqpayd"]
CMD ["--data-dir=/var/lib/pqpay", "--p2p-listen=0.0.0.0:9000", "--rpc-listen=0.0.0.0:8080", "--validator"]
