#!/usr/bin/env bash
# Tests .github/scripts/publish-release.sh against a stub gh that logs its calls.
# Covers the v2026.12.09.1743 failure: main promoting an existing pre-release exited 1.
set -uo pipefail

root="$(cd "$(dirname "$0")/../.." && pwd)"
script="$root/.github/scripts/publish-release.sh"
fail=0

run_case() { # name exists prerelease notes expected-pattern...
  local name="$1" exists="$2" pre="$3" notes="$4"; shift 4
  local tmp; tmp="$(mktemp -d)"
  mkdir -p "$tmp/bin" "$tmp/dist"
  echo bin > "$tmp/dist/cmddy.tar.gz"
  cat > "$tmp/bin/gh" <<STUB
#!/usr/bin/env bash
echo "gh \$*" >> "$tmp/calls"
if [ "\$1 \$2" = "release view" ]; then [ "$exists" = "yes" ]; exit; fi
exit 0
STUB
  chmod +x "$tmp/bin/gh"
  if ! (cd "$tmp" && PATH="$tmp/bin:$PATH" TAG=v1 NOTES="$notes" PRERELEASE="$pre" GITHUB_SHA=abc bash "$script"); then
    echo "FAIL $name: script exited non-zero"; fail=1
  fi
  for want in "$@"; do
    if ! grep -qF -- "$want" "$tmp/calls"; then
      echo "FAIL $name: no call matching: $want"; cat "$tmp/calls"; fail=1
    fi
  done
  [ -f "$tmp/dist/SHA256SUMS" ] || { echo "FAIL $name: SHA256SUMS missing"; fail=1; }
  rm -rf "$tmp"
}

run_case "promote existing pre-release" yes false notes.md \
  "gh release upload v1" "gh release edit v1 --prerelease=false --latest --notes-file notes.md"
run_case "update existing pre-release" yes true notes.md \
  "gh release edit v1 --prerelease --notes-file notes.md"
run_case "update existing release without notes" yes false "" \
  "gh release edit v1 --prerelease=false --latest"
run_case "create full release" no false notes.md \
  "gh release create v1 --title CMDdy v1 --target abc --prerelease=false --latest --notes-file notes.md"
run_case "create pre-release with generated notes" no true "" \
  "gh release create v1 --title CMDdy v1 --target abc --prerelease --generate-notes"

[ "$fail" = 0 ] && echo "publish-release: all cases passed"
exit "$fail"
