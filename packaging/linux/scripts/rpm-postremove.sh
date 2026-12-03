# post-remove (RPM). The config (/etc/cmddy), the data (/var/lib/cmddy) and the cmddy
# account are kept so hosts and certificates are never lost.
if [ -d /run/systemd/system ]; then
	systemctl daemon-reload >/dev/null 2>&1 || :
fi
if [ "$1" = 0 ]; then
	rm -rf /var/spool/cmddy-update /var/lib/cmddy-update
	echo "Kept /etc/cmddy and /var/lib/cmddy. Remove them by hand if wanted."
fi
