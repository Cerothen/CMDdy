#!/bin/sh
# Container entrypoint for CMDdy. As root it prepares /data (owned by the cmddy account),
# writes a first config.yaml if there is none, then runs CMDdy as cmddy. Run with
# --user to skip the root step (then /data must already be writable by that user).
#
# Environment:
#   CMDDY_ADMIN_PASSWORD  admin password for a new config (default: random, printed once)
#   CMDDY_HTTP_PORT       HTTP port Caddy serves hosts on, for a new config (default 80)
#   CMDDY_HTTPS_PORT      HTTPS port, for a new config (default 443)
set -e
DATA=/data
CONF="$DATA/config.yaml"

if [ "$(id -u)" = 0 ]; then
	mkdir -p "$DATA/home"
	# Hand the data to the service account (only when it is not already its own).
	if [ "$(stat -c %u "$DATA")" != "$(id -u cmddy)" ]; then
		chown -R cmddy:cmddy "$DATA"
	fi
	chown cmddy:cmddy "$DATA/home"
	# /data/logs may be a volume of its own, shared with a log reader such as CrowdSec.
	mkdir -p "$DATA/logs"
	if [ "$(stat -c %u "$DATA/logs")" != "$(id -u cmddy)" ]; then
		chown -R cmddy:cmddy "$DATA/logs"
	fi
	chmod 0700 "$DATA"
	exec su-exec cmddy:cmddy "$0" "$@"
fi

mkdir -p "$DATA/home"
if [ ! -e "$CONF" ]; then
	echo "================================================================"
	if [ -n "${CMDDY_ADMIN_PASSWORD:-}" ]; then
		cmddy --init-config "$CONF" --http-port "${CMDDY_HTTP_PORT:-80}" --https-port "${CMDDY_HTTPS_PORT:-443}" >/dev/null
		hash=$(cmddy --hash-password "$CMDDY_ADMIN_PASSWORD" | tail -n 1)
		sed -i "s|^password_hash:.*|password_hash: \"$hash\"|" "$CONF"
		echo "Created $CONF. Sign in as admin with the password in CMDDY_ADMIN_PASSWORD."
	else
		cmddy --init-config "$CONF" --http-port "${CMDDY_HTTP_PORT:-80}" --https-port "${CMDDY_HTTPS_PORT:-443}"
	fi
	echo "Web UI: https://<docker host>:8443"
	echo "================================================================"
fi
exec cmddy "$@"
