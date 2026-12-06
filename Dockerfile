# syntax=docker/dockerfile:1

ARG GRYPE_VERSION=v0.122.1

# Stage 1: build the adapter. Standard-library-only, so there is no
# go.sum to vendor; CGO_ENABLED=0 produces a static binary.
FROM --platform=$BUILDPLATFORM golang:1.26 AS builder
ARG TARGETOS=linux
ARG TARGETARCH
WORKDIR /src
COPY go.mod ./
COPY cmd/ cmd/
COPY internal/ internal/
COPY pkg/ pkg/
RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} \
    go build -trimpath -ldflags="-s -w" -o /out/adapter ./cmd/adapter

# Stage 2: the grype binary, taken verbatim from the official image
# (it lives at /grype), so Grype upgrades are a version bump only.
FROM anchore/grype:${GRYPE_VERSION} AS grype

# Stage 3: minimal runtime.
FROM gcr.io/distroless/static:nonroot
COPY --from=grype /grype /usr/bin/grype
COPY --from=builder /out/adapter /adapter
ENV SCANNER_GRYPE_PATH=/usr/bin/grype
USER 65532:65532
ENTRYPOINT ["/adapter"]
