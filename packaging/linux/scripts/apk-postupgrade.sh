#!/bin/sh
/usr/lib/cmddy/setup.sh openrc
rc-service cmddy --ifstarted restart || true
exit 0
