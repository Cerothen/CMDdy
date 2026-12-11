#!/usr/bin/env sh
# Builds CMDdy into ./dist:
#   - executables for Windows, Linux, macOS and FreeBSD
#   - Debian/Ubuntu .deb (amd64, arm64)               packaging/mkpkg
#   - Fedora/RHEL/Rocky/Alma/openSUSE .rpm (x86_64, aarch64)
#   - Arch Linux .pkg.tar.zst (x86_64, aarch64)
#   - Alpine .apk (x86_64, aarch64)                   packaging/linuxpkg (nfpm)
#   - OpenWrt / GL.iNet .ipk and .apk (aarch64, armv7, mips, mipsel, x86_64)
#   - OPNsense .pkg (FreeBSD 14 amd64)                packaging/mkpkg
#   - Docker image cmddy:<version> (when docker is installed; skip with DOCKER=0)
#   - Flatpak bundle (when flatpak-builder is installed; skip with FLATPAK=0)
# Needs Go 1.24+ (newer toolchains are fetched automatically). No CGO is required, and no
# dpkg-deb, rpmbuild, makepkg, abuild or FreeBSD machine: the packages are written in Go.
#
# Options (environment): VERSION (default: today's date), DOCKER=0, FLATPAK=0,
# DOCKER_PLATFORMS (e.g. linux/amd64,linux/arm64 to build a multi-arch image with buildx).
set -eu
cd "$(dirname "$0")"
VERSION="${VERSION:-$(date +%Y.%m.%d)}"
mkdir -p dist

for target in linux/amd64 linux/arm64 windows/amd64 windows/arm64 darwin/arm64 freebsd/amd64; do
  os="${target%/*}"
  arch="${target#*/}"
  out="dist/cmddy-${os}-${arch}"
  [ "$os" = "windows" ] && out="${out}.exe"
  echo "building ${out}"
  CGO_ENABLED=0 GOOS="$os" GOARCH="$arch" go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" -o "$out" .
done

# Debian / Ubuntu
for arch in amd64 arm64; do
  go run ./packaging/mkpkg deb -bin "dist/cmddy-linux-${arch}" -arch "$arch" -version "$VERSION" -out "dist/cmddy_${VERSION}_${arch}.deb"
done

# RPM, Arch Linux and Alpine (packaging/linux/nfpm.yaml)
for arch in amd64 arm64; do
  for packager in rpm archlinux apk; do
    go run -C packaging/linuxpkg . -root ../.. -bin "dist/cmddy-linux-${arch}" -arch "$arch" \
      -version "$VERSION" -packager "$packager" -out dist
  done
done

# OpenWrt / GL.iNet: .ipk (opkg) and .apk (apk, OpenWrt 25.12+) per CPU family.
# MIPS routers seldom have an FPU, so the MIPS builds use software floating point.
for t in aarch64:arm64 armv7:arm mips:mips mipsel:mipsle x86_64:amd64; do
  cpu="${t%%:*}"
  arch="${t#*:}"
  bin="dist/cmddy-linux-${arch}"
  [ -f "$bin" ] || CGO_ENABLED=0 GOOS=linux GOARCH="$arch" GOARM=7 GOMIPS=softfloat \
    go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" -o "$bin" .
  for packager in ipk apk; do
    go run -C packaging/linuxpkg . -root ../.. -bin "$bin" -openwrt "$cpu" -version "$VERSION" \
      -packager "$packager" -out dist
  done
done

# OPNsense
go run ./packaging/mkpkg opnsense -bin dist/cmddy-freebsd-amd64 -version "$VERSION" -out "dist/cmddy-${VERSION}.pkg"

# Docker image
if [ "${DOCKER:-1}" != 0 ] && command -v docker >/dev/null 2>&1; then
  if [ -n "${DOCKER_PLATFORMS:-}" ]; then
    echo "building docker image cmddy:${VERSION} for ${DOCKER_PLATFORMS}"
    docker buildx build --platform "$DOCKER_PLATFORMS" --build-arg VERSION="$VERSION" \
      -t "cmddy:${VERSION}" -t cmddy:latest .
  else
    echo "building docker image cmddy:${VERSION}"
    docker build --build-arg VERSION="$VERSION" -t "cmddy:${VERSION}" -t cmddy:latest .
    docker save "cmddy:${VERSION}" | gzip > "dist/cmddy-docker-${VERSION}.tar.gz"
  fi
else
  echo "skipping the docker image (docker not found or DOCKER=0)"
fi

# Flatpak (needs flatpak-builder and the org.freedesktop.Platform/Sdk 24.08 runtimes:
#   flatpak install flathub org.freedesktop.Platform//24.08 org.freedesktop.Sdk//24.08)
if [ "${FLATPAK:-1}" != 0 ] && command -v flatpak-builder >/dev/null 2>&1; then
  for farch in x86_64 aarch64; do
    if [ "$farch" = "$(uname -m)" ] || flatpak info --show-ref "org.freedesktop.Platform/${farch}/24.08" >/dev/null 2>&1; then
      echo "building flatpak (${farch})"
      flatpak-builder --arch="$farch" --force-clean --repo=dist/flatpak-repo "dist/flatpak-build-${farch}" \
        packaging/flatpak/io.github.cerothen.CMDdy.yml
      flatpak build-bundle --arch="$farch" dist/flatpak-repo "dist/cmddy-${VERSION}-${farch}.flatpak" io.github.cerothen.CMDdy
    fi
  done
else
  echo "skipping the flatpak (flatpak-builder not found or FLATPAK=0)"
fi

echo "done: dist/"
