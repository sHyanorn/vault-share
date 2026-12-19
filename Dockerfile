# The client and vaultd build on the build machine's platform; vaultd is
# cross-compiled for the image's.
FROM --platform=$BUILDPLATFORM node:22.23.5-alpine@sha256:4e5e4d771c83a7427bf92fa7706b43a3bb0e0374ff2583319a4af2e46e05e694 AS web
WORKDIR /src
COPY web/package.json web/package-lock.json ./
RUN npm ci --no-audit --no-fund --ignore-scripts
COPY web/ ./
RUN npm run build

FROM --platform=$BUILDPLATFORM golang:1.27.5-alpine@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS server
WORKDIR /src
COPY server/go.mod server/go.sum ./
RUN go mod download
COPY server/ ./
ARG TARGETOS TARGETARCH
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -ldflags="-s -w" -o /out/vaultd ./cmd/vaultd \
    && mkdir -p /out/data

# Static binary, no shell, runs as uid 65532.
FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab
COPY --from=server /out/vaultd /vaultd
COPY --from=server --chown=65532:65532 /out/data /data
COPY --from=web /src/dist /srv/web
ENV VAULT_LISTEN_ADDR=:8080 \
    VAULT_DATA_DIR=/data \
    VAULT_WEB_DIR=/srv/web
EXPOSE 8080
VOLUME /data
ENTRYPOINT ["/vaultd"]
