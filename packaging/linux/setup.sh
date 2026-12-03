#!/bin/sh
# Shared install step of the cmddy RPM, Arch Linux and Alpine packages: creates the
# "cmddy" service account, gives it the data directory, and writes a first config with a
# random admin password (printed once). Safe to run again: an existing config and existing
# data are never replaced.
set -e
DATA=/var/lib/cmddy
ETC=/etc/cmddy

if ! getent passwd cmddy >/dev/null 2>&1 && ! grep -q '^cmddy:' /etc/passwd 2>/dev/null; then
	nologin=/sbin/nologin
	for n in /usr/sbin/nologin /sbin/nologin /usr/bin/nologin; do
		if [ -x "$n" ]; then nologin=$n; break; fi
	done
	if [ -f /usr/lib/sysusers.d/cmddy.conf ] && command -v systemd-sysusers >/dev/null 2>&1; then
		systemd-sysusers /usr/lib/sysusers.d/cmddy.conf
	elif command -v useradd >/dev/null 2>&1; then
		useradd --system --user-group --home-dir "$DATA" --no-create-home --shell "$nologin" \
			--comment "CMDdy service" cmddy
	else
		# BusyBox (Alpine)
		addgroup -S cmddy 2>/dev/null || true
		adduser -S -D -H -h "$DATA" -s "$nologin" -G cmddy -g "CMDdy service" cmddy
	fi
fi

# Data: only the service account can read it (database, keys, certificates).
if [ -d "$DATA" ] && [ "$(stat -c %U "$DATA" 2>/dev/null)" != cmddy ]; then
	# Data copied in by hand (or from an earlier manual install): hand it to the account.
	chown -R cmddy:cmddy "$DATA"
fi
install -d -o cmddy -g cmddy -m 0700 "$DATA" "$DATA/home"
install -d -o root -g cmddy -m 0750 "$ETC"
if [ "$1" = systemd ]; then
	# Update helper (cmddy-update.path): CMDdy drops update requests in the spool; root
	# reports in the status folder.
	install -d -o root -g cmddy -m 0770 /var/spool/cmddy-update
	install -d -o root -g root -m 0755 /var/lib/cmddy-update
fi
if [ "$1" = openrc ]; then
	install -d -o cmddy -g cmddy -m 0750 /var/log/cmddy
fi

if [ ! -e "$ETC/config.yaml" ]; then
	echo "================================================================"
	/usr/bin/cmddy --init-config "$ETC/config.yaml"
	echo "Web UI: https://<this machine>:8443  (config: $ETC/config.yaml)"
	echo "================================================================"
fi
chown root:cmddy "$ETC/config.yaml"
chmod 0640 "$ETC/config.yaml"
