#!/usr/bin/env bash
# Build the release archives into dist/ (make dist VERSION=v1.2.3):
#
#   qt_<ver>_linux_<arch>.tar.gz   qt, qtd, qt-agent, qtd.service, LICENSE (+ vmlinux on amd64 if built)
#   qt_<ver>_darwin_<arch>.tar.gz  qt (a client for --host), LICENSE
#   qt_<ver>_windows_amd64.zip     qt.exe (a client for --host), LICENSE
#   install.sh                     the installer, for `curl ... | sudo bash`
#   SHA256SUMS                     of all of the above (the release workflow signs it)
#
# Archives are reproducible: fixed file order, owner and mtime (the commit time).
set -euo pipefail

REPO=$(cd "$(dirname "$0")/.." && pwd)
cd "$REPO"
VERSION=${VERSION:?VERSION=vX.Y.Z}
OUT=${OUT:-$REPO/dist}
MODULE=$(go list -m)
COMMIT=$(git rev-parse HEAD)
EPOCH=$(git log -1 --format=%ct)
DATE=$(date -u -d "@$EPOCH" +%Y-%m-%dT%H:%M:%SZ)
LDFLAGS="-s -w -X $MODULE/internal/version.Version=$VERSION -X $MODULE/internal/version.Commit=$COMMIT -X $MODULE/internal/version.Date=$DATE"

rm -rf "$OUT"
mkdir -p "$OUT"
stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT

build() { # GOOS GOARCH OUTDIR BINARY...
	local os=$1 arch=$2 dir=$3
	shift 3
	mkdir -p "$dir"
	cp LICENSE "$dir/"
	for b in "$@"; do
		local ext=""
		[ "$os" = windows ] && ext=.exe
		GOOS=$os GOARCH=$arch CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags "$LDFLAGS" -o "$dir/$b$ext" "./cmd/$b"
	done
}

tarball() { # DIR NAME
	tar --sort=name --owner=0 --group=0 --numeric-owner --mtime="@$EPOCH" -C "$1" -cf - . | gzip -n -9 >"$OUT/$2"
}

for arch in amd64 arm64; do
	d=$stage/linux-$arch
	build linux "$arch" "$d" qt qtd qt-agent
	cp contrib/systemd/qtd.service "$d/"
	if [ "$arch" = amd64 ]; then
		shopt -s nullglob
		kernels=(bin/kernel/vmlinux-*-qt)
		shopt -u nullglob
		k=""
		[ ${#kernels[@]} -gt 0 ] && k=${kernels[-1]}
		if [ -n "$k" ]; then
			cp "$k" "$d/vmlinux"
		else
			echo "dist: no guest kernel in bin/kernel (make kernel): linux_amd64 ships without vm isolation" >&2
		fi
	fi
	tarball "$d" "qt_${VERSION}_linux_${arch}.tar.gz"
done
for arch in amd64 arm64; do
	d=$stage/darwin-$arch
	build darwin "$arch" "$d" qt
	tarball "$d" "qt_${VERSION}_darwin_${arch}.tar.gz"
done
d=$stage/windows-amd64
build windows amd64 "$d" qt
touch -d "@$EPOCH" "$d/qt.exe" "$d/LICENSE"
(cd "$d" && python3 -m zipfile -c "$OUT/qt_${VERSION}_windows_amd64.zip" LICENSE qt.exe) # python3: on every Ubuntu, unlike zip

cp scripts/install.sh "$OUT/install.sh"
(cd "$OUT" && sha256sum -- * >SHA256SUMS)
cat "$OUT/SHA256SUMS"
