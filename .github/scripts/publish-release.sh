#!/usr/bin/env bash
# Publishes the GitHub release for $TAG with the files in dist/.
# Env: TAG, NOTES (notes file, may be empty), PRERELEASE (true|false), GITHUB_SHA.
# A dev push with new notes creates a pre-release (and its tag); the following main
# push reuses that tag, so an existing release is updated and promoted to a full release.
set -euo pipefail

(cd dist && sha256sum * > SHA256SUMS)

if [ "$PRERELEASE" = "true" ]; then
  kind=(--prerelease)
else
  kind=(--prerelease=false --latest)
fi

if gh release view "$TAG" >/dev/null 2>&1; then
  gh release upload "$TAG" dist/* --clobber
  edit=("${kind[@]}")
  if [ -n "$NOTES" ]; then edit+=(--notes-file "$NOTES"); fi
  gh release edit "$TAG" "${edit[@]}"
else
  args=(--title "CMDdy ${TAG}" --target "$GITHUB_SHA" "${kind[@]}")
  if [ -n "$NOTES" ]; then args+=(--notes-file "$NOTES"); else args+=(--generate-notes); fi
  gh release create "$TAG" "${args[@]}" dist/*
fi
