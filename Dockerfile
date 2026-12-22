# CMDdy container image: CMDdy plus a stock Caddy, running as the unprivileged "cmddy"
# account with everything it keeps in /data.
#
#   docker build -t cmddy --build-arg VERSION=2026.11.30 .
#   docker compose -f packaging/docker/compose.yaml up -d
#
# Build arguments: VERSION (shown in the UI), CADDY_IMAGE (where the bundled caddy
# binary comes from; use your own image to bundle a Caddy with plugins).
ARG CADDY_IMAGE=caddy:2-alpine

FROM golang:1.27-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY *.go ./
COPY internal ./internal
# The port agent's source is embedded too: CMDdy builds agents from it.
COPY cmd ./cmd
COPY frontend ./frontend
# Embedded into the binary for the built-in Help viewer.
COPY README.md README-linux.md CHANGELOG.md ./
COPY docs ./docs
ARG VERSION=dev
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" -o /out/cmddy .

FROM ${CADDY_IMAGE} AS caddy

FROM alpine:3.22
RUN apk add --no-cache ca-certificates tzdata su-exec \
	&& addgroup -S -g 1000 cmddy \
	&& adduser -S -D -H -u 1000 -G cmddy -h /data -s /sbin/nologin -g "CMDdy service" cmddy
COPY --from=caddy /usr/bin/caddy /usr/bin/caddy
COPY --from=build /out/cmddy /usr/bin/cmddy
COPY --chmod=755 packaging/docker/entrypoint.sh /usr/local/bin/docker-entrypoint.sh
ENV HOME=/data/home \
	CMDDY_HTTP_PORT=80 \
	CMDDY_HTTPS_PORT=443
VOLUME /data
# 8443: web UI. 80/443: sites served by Caddy (and 443/udp for HTTP/3).
EXPOSE 8443 80 443 443/udp
# Plain HTTP from the loopback address is answered without a redirect.
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
	CMD wget -q -O /dev/null http://127.0.0.1:8443/api/openapi.json || exit 1
ENTRYPOINT ["/usr/local/bin/docker-entrypoint.sh"]
CMD ["--datadir", "/data"]
