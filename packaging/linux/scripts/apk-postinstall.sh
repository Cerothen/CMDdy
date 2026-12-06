#!/bin/sh
/usr/lib/cmddy/setup.sh openrc
rc-update add cmddy default >/dev/null 2>&1 || true
rc-service cmddy start || true
exit 0
