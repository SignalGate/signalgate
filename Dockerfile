# The signalgate image: one static binary that runs every role (serve,
# worker, bootstrap, admin, demo, keys, ...), with the browser collector
# embedded, on a distroless base with no shell or package manager.
#
#   make image                     # signalgate-local:0.1.0-dev, this platform
#   docker buildx build --platform linux/amd64 --build-arg VERSION=0.1.0-dev .
#
# Both build stages run on the build host's platform: the collector is plain
# JavaScript, and Go cross-compiles the binary for the target platform.

# The release version the binary reports (`signalgate version`); the
# collector's versioned URL and script tag need a release or pre-release
# version such as 0.1.0 or 0.1.0-dev.
ARG VERSION=dev

# Stage 1: build the browser collector into collector/browser/dist.
FROM --platform=$BUILDPLATFORM node:22-alpine AS collector
WORKDIR /src/collector/browser
COPY collector/browser/package.json collector/browser/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY collector/browser/ ./
RUN npm run build

# Stage 2: build the static binary for the target platform.
FROM --platform=$BUILDPLATFORM golang:1.26.12-alpine AS build
ARG VERSION
ARG TARGETOS
ARG TARGETARCH
ENV CGO_ENABLED=0 GOTOOLCHAIN=local
WORKDIR /src
COPY . .
COPY --from=collector /src/collector/browser/dist/ collector/browser/dist/
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build -trimpath -ldflags "-s -w -X main.version=$VERSION" \
      -o /out/usr/local/bin/signalgate ./cmd/signalgate
# A binary built for this host's platform runs here: it must embed a
# well-formed collector build. A cross-compiled one is checked by running
# the finished image (under emulation).
RUN if [ "$TARGETOS/$TARGETARCH" = "$(go env GOHOSTOS)/$(go env GOHOSTARCH)" ]; then \
      /out/usr/local/bin/signalgate version --require-collector; \
    fi
# The licence files the image ships in /usr/share/doc/signalgate: the
# project's LICENSE and NOTICE, and THIRD_PARTY_NOTICES, which the licence
# check (internal/ci/cmd/sgci, a build tool the image does not carry)
# writes from the modules the binary links on the release targets, as
# `make notices` does; it fails the build on a licence outside its
# allowlist.
COPY LICENSE NOTICE /out/usr/share/doc/signalgate/
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    go run -buildvcs=false ./internal/ci/cmd/sgci notices --out /out/usr/share/doc/signalgate/THIRD_PARTY_NOTICES
# The mount points of the three secret volumes. A named volume mounted on
# an empty image directory takes that directory's owner and mode on first
# use, so they belong to the image's user (65532, distroless nonroot).
RUN mkdir -p /out/var/lib/signalgate/db /out/var/lib/signalgate/app /out/var/lib/signalgate/keyring \
 && chmod 0755 /out/var/lib/signalgate \
 && chmod 0700 /out/var/lib/signalgate/db /out/var/lib/signalgate/app /out/var/lib/signalgate/keyring

# Stage 3: the runtime image (CA bundle, tzdata, uid and gid 65532).
FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab
ARG VERSION
LABEL org.opencontainers.image.title="signalgate" \
      org.opencontainers.image.description="SignalGate Open Source: server, worker and CLI in one binary" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.version="$VERSION"
COPY --from=build --chown=65532:65532 /out/var/lib/signalgate/ /var/lib/signalgate/
COPY --from=build /out/usr/local/bin/signalgate /usr/local/bin/signalgate
COPY --from=build /out/usr/share/doc/signalgate/ /usr/share/doc/signalgate/
USER 65532:65532
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/signalgate"]
CMD ["serve"]
