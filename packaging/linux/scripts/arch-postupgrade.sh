/usr/lib/cmddy/setup.sh systemd
systemctl daemon-reload >/dev/null 2>&1 || true
systemctl enable --now cmddy-update.path >/dev/null 2>&1 || true
systemctl try-restart cmddy.service >/dev/null 2>&1 || true
