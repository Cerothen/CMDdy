#!/usr/bin/env bash
# Builds the Caddy binaries the tests use into test/caddy/:
#   caddy-stock  plain Caddy, no plugins
#   caddy-full   Caddy with every plugin in plugins.txt
# CI runs this once per run (cached); locally run it once, then `go test ./...` finds them.
set -euo pipefail
cd "$(dirname "$0")"
GOBIN="$PWD/.gobin" go install github.com/caddyserver/caddy/v2/cmd/caddy@latest
mv -f .gobin/caddy caddy-stock && rm -rf .gobin
args=()
while read -r mod; do
  mod="${mod%%#*}"; mod="${mod//[[:space:]]/}"
  case "$mod" in
    replace:*) args+=(--replace "${mod#replace:}") ;;
    ?*) args+=(--with "$mod") ;;
  esac
done < plugins.txt
go run github.com/caddyserver/xcaddy/cmd/xcaddy@latest build --output caddy-full "${args[@]}"
./caddy-full list-modules --packages >/dev/null
echo "built $(./caddy-full version)"
