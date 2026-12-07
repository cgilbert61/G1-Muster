FROM --platform=$BUILDPLATFORM golang:1.26-alpine AS builder
WORKDIR /src

ARG TARGETOS=linux
ARG TARGETARCH=amd64

COPY . .
RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build \
    -mod=vendor \
    -buildvcs=false \
    -trimpath \
    -ldflags="-s -w" \
    -o /out/muster ./cmd/muster

FROM scratch
LABEL org.opencontainers.image.title="G1 Muster" \
      org.opencontainers.image.description="Post-Quantum Estate Scanner & Fixer (Ed25519 + ML-DSA-65 FIPS 204)" \
      org.opencontainers.image.source="https://github.com/cgilbert61/G1-Muster" \
      org.opencontainers.image.licenses="Apache-2.0"
COPY --from=builder /out/muster /muster
USER 65532:65532
HEALTHCHECK --interval=30s --timeout=3s --retries=3 CMD ["/muster", "version"]
ENTRYPOINT ["/muster"]
