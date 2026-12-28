#!/bin/sh
# Starts CMDdy inside the Flatpak sandbox.
#   flatpak run io.github.cerothen.CMDdy          run in the foreground (Ctrl+C stops it)
#   flatpak run io.github.cerothen.CMDdy --open   start it in the background if needed,
#                                                     then open the web UI (the menu entry)
#   flatpak run io.github.cerothen.CMDdy <options> any other cmddy options (see --help)
# Data and config: ~/.var/app/io.github.cerothen.CMDdy/data/cmddy
DATA="${XDG_DATA_HOME:-$HOME/.local/share}/cmddy"
CONF="$DATA/config.yaml"
URL="https://localhost:8443/"
mkdir -p "$DATA"

if [ ! -e "$CONF" ]; then
	# First start: random admin password, kept (readable only by you) in first-start.txt.
	umask 077
	/app/bin/cmddy --init-config "$CONF" --http-port 10080 --https-port 10443 | tee "$DATA/first-start.txt"
fi

running() {
	curl -s -o /dev/null --max-time 2 "http://127.0.0.1:8443/api/openapi.json"
}

case "$1" in
--open)
	if ! running; then
		mkdir -p "$DATA/logs/cmddy"
		nohup /app/bin/cmddy --config "$CONF" --datadir "$DATA" >>"$DATA/logs/cmddy/service.log" 2>&1 &
		i=0
		while ! running && [ $i -lt 30 ]; do sleep 0.5; i=$((i + 1)); done
	fi
	if [ -e "$DATA/first-start.txt" ]; then
		xdg-open "$DATA/first-start.txt" >/dev/null 2>&1 || true
	fi
	exec xdg-open "$URL"
	;;
"")
	exec /app/bin/cmddy --config "$CONF" --datadir "$DATA"
	;;
*)
	exec /app/bin/cmddy "$@"
	;;
esac
