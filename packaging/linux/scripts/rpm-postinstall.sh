# post-install (RPM). $1: 1 = first install, 2 = upgrade.
/usr/lib/cmddy/setup.sh systemd
if [ -d /run/systemd/system ]; then
	systemctl daemon-reload >/dev/null 2>&1 || :
	systemctl enable --now cmddy-update.path >/dev/null 2>&1 || :
	if [ "$1" = 1 ]; then
		systemctl enable --now cmddy.service >/dev/null 2>&1 || :
		if systemctl is-active --quiet caddy.service 2>/dev/null; then
			echo "Note: caddy.service is running and holds ports 80 and 443."
			echo "CMDdy runs Caddy itself; stop it with: sudo systemctl disable --now caddy"
		fi
	else
		systemctl try-restart cmddy.service >/dev/null 2>&1 || :
	fi
fi
