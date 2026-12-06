# pre-remove (RPM). $1: 0 = removal, 1 = upgrade (the new version restarts it).
if [ "$1" = 0 ] && [ -d /run/systemd/system ]; then
	systemctl disable --now cmddy.service cmddy-update.path >/dev/null 2>&1 || :
fi
