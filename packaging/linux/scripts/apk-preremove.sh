#!/bin/sh
rc-service cmddy --ifstarted stop || true
rc-update del cmddy default >/dev/null 2>&1 || true
exit 0
