systemctl daemon-reload >/dev/null 2>&1 || true
rm -rf /var/spool/cmddy-update /var/lib/cmddy-update
echo "Kept /etc/cmddy and /var/lib/cmddy. Remove them by hand if wanted."
