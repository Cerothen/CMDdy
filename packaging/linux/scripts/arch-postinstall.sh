/usr/lib/cmddy/setup.sh systemd
systemctl daemon-reload >/dev/null 2>&1 || true
echo "Start CMDdy now and at boot with: sudo systemctl enable --now cmddy"
