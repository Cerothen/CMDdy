#!/bin/sh
# Lets the cmddy account, and no other, listen on ports 80 and 443 without root rights
# (mac_portacl(4)). "on" and "off"; run as root by rc.d/cmddy and webports.php.
uid=$(id -u cmddy 2>/dev/null) || exit 1
mine="uid:${uid}:tcp:80,uid:${uid}:tcp:443,uid:${uid}:udp:443"
loaded() { sysctl -n security.mac.portacl.rules >/dev/null 2>&1; }

# Rules someone else set stay as they are.
others=""
if loaded; then
	others=$(sysctl -n security.mac.portacl.rules | tr ',' '\n' | grep -v "^uid:${uid}:" | paste -s -d , -)
fi

case "$1" in
on)
	loaded || kldload mac_portacl || exit 1
	# The rules first: from then on only they open ports below 1024 to other accounts.
	sysctl security.mac.portacl.rules="${others:+${others},}${mine}" >/dev/null || exit 1
	sysctl net.inet.ip.portrange.reservedhigh=0 >/dev/null || exit 1
	;;
off)
	loaded || exit 0
	if [ -z "${others}" ]; then
		sysctl net.inet.ip.portrange.reservedhigh=1023 >/dev/null
	fi
	sysctl security.mac.portacl.rules="${others}" >/dev/null
	;;
*)
	echo "usage: lowports.sh on|off" >&2
	exit 1
	;;
esac
