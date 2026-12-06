#!/usr/bin/env sh
# Writes THIRD_PARTY_LICENSES.md: every Go module linked into the CMDdy binaries
# (all release targets), plus the Go standard library, with each module's LICENSE, NOTICE
# and third-party notice files reproduced in full from the module cache.
# Run from the source folder: ./gen-third-party.sh > THIRD_PARTY_LICENSES.md
set -eu
cd "$(dirname "$0")"
MC="$(go env GOMODCACHE)"
GOROOT_DIR="$(go env GOROOT)"
GOVER="$(go env GOVERSION)"

mods="$(for t in linux/amd64 linux/arm64 windows/amd64 windows/arm64 darwin/arm64 freebsd/amd64; do
  GOOS="${t%/*}" GOARCH="${t#*/}" go list -deps -f '{{if .Module}}{{.Module.Path}}@{{.Module.Version}}{{end}}' . 2>/dev/null
done | grep -v '^github.com/Cerothen/CMDdy@' | sort -u)"

cat <<EOF
# Third-party software in CMDdy

The CMDdy executables are built with Go and statically include the Go standard
library and the Go modules listed below. Their copyright notices and license terms are
reproduced in full in this file, as their licenses require for redistribution in binary form.

Software that CMDdy **downloads or builds on your machine** (Caddy, Caddy plugins,
xcaddy, the Go toolchain, GeoIP databases) is not included in the download; see the
"Third-party software and services" section of README.md.

| Component | Version |
| --- | --- |
| Go standard library and runtime | ${GOVER} |
EOF
for m in $mods; do
  echo "| ${m%@*} | ${m#*@} |"
done
# Browser libraries embedded with the web UI (frontend/static/vendor, see its README).
VENDOR="../frontend/static/vendor"
for d in "$VENDOR"/*/; do
  [ -f "$d/VERSION" ] || continue
  echo "| $(basename "$d") (web UI) | $(cat "$d/VERSION") |"
done
echo

section() { # title, dir
  echo
  echo "---"
  echo
  echo "## $1"
  echo
  found=0
  for f in "$2"/LICENSE* "$2"/LICENCE* "$2"/COPYING* "$2"/NOTICE* "$2"/PATENTS; do
    [ -f "$f" ] || continue
    found=1
    echo "### $(basename "$f")"
    echo
    echo '````text'
    cat "$f"
    echo
    echo '````'
    echo
  done
  [ "$found" = 1 ] || echo "(no license file found in the module; see its source repository)"
}

section "Go standard library and runtime (${GOVER})" "$GOROOT_DIR"
for m in $mods; do
  p="${m%@*}"
  v="${m#*@}"
  # The module cache escapes upper-case letters as !lower.
  ep="$(printf '%s' "$p" | sed 's/\([A-Z]\)/!\L\1/g')"
  section "$p $v" "$MC/$ep@$v"
done
for d in "$VENDOR"/*/; do
  [ -f "$d/VERSION" ] || continue
  section "$(basename "$d") $(cat "$d/VERSION") (web UI)" "$d"
done
