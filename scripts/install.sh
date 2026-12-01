#!/usr/bin/env bash
# Install quarantine (qt, qtd) on Ubuntu 22.04 or 24.04, including WSL2 with systemd.
#
#   curl -fsSL https://github.com/demotica2341-beep/Quaarant/releases/latest/download/install.sh | sudo bash
#   sudo bash install.sh --version v0.1.0      # a given release
#   sudo bash install.sh --from dist/          # archives from `make dist`, no download
#   sudo bash install.sh --uninstall           # remove (sandboxes and images in /var/lib/quarantine stay)
#
# Every release's SHA256SUMS is signed in GitHub Actions with Sigstore (keyless). Before
# installing anything from it, this script checks that signature with a pinned cosign: the
# signer must be this repository's release workflow at the very tag being installed. Then
# it checks the archive against SHA256SUMS. runsc comes from gVisor's signed apt repository,
# firecracker/jailer from their release tarball, pinned by sha256 below.
#
# Running it again upgrades in place; running sandboxes survive (qtd adopts them).
set -euo pipefail

REPO=demotica2341-beep/Quaarant
COSIGN_VERSION=v3.1.4
COSIGN_SHA256_AMD64=424e2c97d0b45fd7a6b608a87f090f35633f4c23ece5f092d48bba11aaf4bbfa
COSIGN_SHA256_ARM64=ade83b7aac62e131cacfe96d958948b2150cc9efec46a570a2649b8e27dedad2
FC_VERSION=v1.18.0
FC_SHA256_X86_64=1ac8eec866dd5eea14efecf6323e22b23eea24054545338a5b34bc5bca6623cd
FC_SHA256_AARCH64=2a6130ff0338901ff9d7fbd73ce046c6b1c6123889dc84a34d678aa53bd0c0c2
PREFIX=/usr/local
LIBDIR=$PREFIX/lib/quarantine

say() { printf '\033[1minstall:\033[0m %s\n' "$*"; }
die() { printf 'install: error: %s\n' "$*" >&2; exit 1; }

usage() {
	cat <<EOF
usage: sudo bash install.sh [options]

  --version TAG     install this release (default: the latest)
  --from DIR        install the archives in DIR (from \`make dist\`) instead of downloading
  --skip-verify     with --from: don't require a signature (a local, unsigned build)
  --no-vm           skip Firecracker and vm isolation even if /dev/kvm is there
  --user NAME       add NAME to the quarantine group (default: \$SUDO_USER)
  --force           try on a system other than Ubuntu 22.04/24.04
  --uninstall       stop qtd and remove what this script installed
EOF
}

TAG="" FROM="" SKIP_VERIFY="" NO_VM="" USER_NAME="${SUDO_USER:-}" FORCE="" UNINSTALL=""
while [ $# -gt 0 ]; do
	case $1 in
	--version) TAG=${2:?--version TAG}; shift 2 ;;
	--from) FROM=${2:?--from DIR}; shift 2 ;;
	--skip-verify) SKIP_VERIFY=1; shift ;;
	--no-vm) NO_VM=1; shift ;;
	--user) USER_NAME=${2:?--user NAME}; shift 2 ;;
	--force) FORCE=1; shift ;;
	--uninstall) UNINSTALL=1; shift ;;
	-h | --help) usage; exit 0 ;;
	*) usage >&2; die "unknown option $1" ;;
	esac
done
[ -n "$SKIP_VERIFY" ] && [ -z "$FROM" ] && die "--skip-verify only goes with --from (downloads are always verified)"
[ "$(id -u)" = 0 ] || die "run as root: curl -fsSL https://github.com/$REPO/releases/latest/download/install.sh | sudo bash"

if [ -n "$UNINSTALL" ]; then
	systemctl disable --now qtd 2>/dev/null || true
	rm -f "$PREFIX/bin/qt" "$PREFIX/bin/qtd" /etc/systemd/system/qtd.service
	rm -rf "$LIBDIR"
	systemctl daemon-reload 2>/dev/null || true
	say "removed qt and qtd. Kept: /var/lib/quarantine (sandboxes, images), the quarantine group, runsc, firecracker."
	exit 0
fi

# --- the system ------------------------------------------------------------------------------
# shellcheck source=/dev/null
. /etc/os-release
case "${ID:-}:${VERSION_ID:-}" in
ubuntu:22.04 | ubuntu:24.04) ;;
*) [ -n "$FORCE" ] || die "this installer supports Ubuntu 22.04 and 24.04 (found ${PRETTY_NAME:-unknown}); --force to try anyway" ;;
esac
ARCH=$(dpkg --print-architecture)
case $ARCH in
amd64) FC_ARCH=x86_64 COSIGN_SHA256=$COSIGN_SHA256_AMD64 FC_SHA256=$FC_SHA256_X86_64 ;;
arm64) FC_ARCH=aarch64 COSIGN_SHA256=$COSIGN_SHA256_ARM64 FC_SHA256=$FC_SHA256_AARCH64 ;;
*) die "unsupported architecture $ARCH (amd64 and arm64 are)" ;;
esac
WSL=""
grep -qi microsoft /proc/sys/kernel/osrelease 2>/dev/null && WSL=1
if [ ! -d /run/systemd/system ]; then
	if [ -n "$WSL" ]; then
		die "systemd is not running. In WSL2 add [boot] systemd=true to /etc/wsl.conf, run \`wsl --shutdown\` in Windows, and try again (docs/WSL2.md)"
	fi
	die "systemd is not running (qtd runs as a systemd service)"
fi
[ -f /sys/fs/cgroup/cgroup.controllers ] || die "cgroup v2 is required (unified hierarchy at /sys/fs/cgroup)"

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

# --- packages --------------------------------------------------------------------------------
say "installing packages (nftables, dmsetup, runsc from gVisor's apt repository)"
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq --no-install-recommends ca-certificates curl gnupg nftables dmsetup iproute2 util-linux kmod >/dev/null
if [ ! -f /usr/share/keyrings/gvisor-archive-keyring.gpg ]; then
	curl -fsSL --retry 5 --retry-all-errors --retry-delay 2 https://gvisor.dev/archive.key | gpg --dearmor -o /usr/share/keyrings/gvisor-archive-keyring.gpg
fi
echo "deb [arch=$ARCH signed-by=/usr/share/keyrings/gvisor-archive-keyring.gpg] https://storage.googleapis.com/gvisor/releases release main" >/etc/apt/sources.list.d/gvisor.list
apt-get update -qq
apt-get install -y -qq runsc >/dev/null
say "$(runsc --version | head -1)"

# --- the release -----------------------------------------------------------------------------
fetch() { curl -fsSL --retry 5 --retry-all-errors --retry-delay 2 -o "$tmp/$1" "https://github.com/$REPO/releases/download/$TAG/$1"; }
if [ -n "$FROM" ]; then
	[ -d "$FROM" ] || die "--from $FROM: not a directory"
	shopt -s nullglob
	found=("$FROM"/qt_*_linux_"$ARCH".tar.gz)
	shopt -u nullglob
	[ ${#found[@]} -gt 0 ] && tarball=$(basename "${found[-1]}") || tarball=""
	[ -n "$tarball" ] || die "no qt_*_linux_$ARCH.tar.gz in $FROM (make dist)"
	TAG=${tarball#qt_}
	TAG=${TAG%_linux_"$ARCH".tar.gz}
	cp "$FROM/$tarball" "$FROM/SHA256SUMS" "$tmp/"
	[ -f "$FROM/SHA256SUMS.sigstore.json" ] && cp "$FROM/SHA256SUMS.sigstore.json" "$tmp/"
else
	if [ -z "$TAG" ]; then
		TAG=$(curl -fsSLI -o /dev/null -w '%{url_effective}' "https://github.com/$REPO/releases/latest" 2>/dev/null | sed -n 's#.*/releases/tag/##p')
		if [ -z "$TAG" ]; then # no stable release yet: the newest pre-release
			TAG=$(curl -fsSL --retry 5 --retry-all-errors --retry-delay 2 "https://api.github.com/repos/$REPO/releases?per_page=1" | sed -n 's/.*"tag_name": *"\([^"]*\)".*/\1/p' | head -1)
		fi
		[ -n "$TAG" ] || die "could not find a release of $REPO"
	fi
	tarball=qt_${TAG}_linux_${ARCH}.tar.gz
	say "downloading $REPO $TAG ($ARCH)"
	fetch "$tarball" || die "no $tarball in release $TAG"
	fetch SHA256SUMS
	fetch SHA256SUMS.sigstore.json || die "release $TAG has no signature (SHA256SUMS.sigstore.json)"
fi
case $TAG in v[0-9]*) ;; *) [ -n "$SKIP_VERIFY" ] || die "release tag $TAG does not look like vX.Y.Z" ;; esac

if [ -n "$SKIP_VERIFY" ]; then
	say "NOT verifying a signature (--skip-verify): checksums only"
else
	[ -f "$tmp/SHA256SUMS.sigstore.json" ] || die "no SHA256SUMS.sigstore.json: unsigned (a local build needs --skip-verify)"
	curl -fsSL --retry 5 --retry-all-errors --retry-delay 2 -o "$tmp/cosign" "https://github.com/sigstore/cosign/releases/download/$COSIGN_VERSION/cosign-linux-$ARCH" ||
		die "could not download cosign $COSIGN_VERSION (network?); rerun"
	echo "$COSIGN_SHA256  $tmp/cosign" | sha256sum -c --quiet - || die "cosign $COSIGN_VERSION download does not match its pinned sha256"
	chmod +x "$tmp/cosign"
	identity="https://github.com/$REPO/.github/workflows/release.yml@refs/tags/$TAG"
	"$tmp/cosign" verify-blob --bundle "$tmp/SHA256SUMS.sigstore.json" \
		--certificate-identity "$identity" \
		--certificate-oidc-issuer https://token.actions.githubusercontent.com \
		"$tmp/SHA256SUMS" >/dev/null 2>"$tmp/cosign.err" ||
		die "SHA256SUMS signature check failed (want a signature by $identity): $(tail -2 "$tmp/cosign.err")"
	say "signature OK: SHA256SUMS signed by $REPO's release workflow at $TAG"
fi
(cd "$tmp" && grep -E "^[0-9a-f]{64}  $tarball\$" SHA256SUMS | sha256sum -c --quiet -) || die "$tarball does not match SHA256SUMS"
say "checksum OK: $tarball"
mkdir "$tmp/pkg"
tar -xzf "$tmp/$tarball" -C "$tmp/pkg" --no-same-owner
for f in qt qtd qt-agent qtd.service; do [ -f "$tmp/pkg/$f" ] || die "$tarball lacks $f"; done

# --- vm isolation (optional) -----------------------------------------------------------------
VM=""
if [ -n "$NO_VM" ]; then
	say "vm isolation: skipped (--no-vm)"
elif [ ! -e /dev/kvm ]; then
	if [ -n "$WSL" ]; then
		say "vm isolation: off (no /dev/kvm; in WSL2 set nestedVirtualization=true, docs/WSL2.md)"
	else
		say "vm isolation: off (no /dev/kvm: enable virtualization, or nested virtualization in a VM)"
	fi
elif [ ! -f "$tmp/pkg/vmlinux" ]; then
	say "vm isolation: off (this build has no guest kernel for $ARCH)"
else
	VM=1
	if [ "$(firecracker --version 2>/dev/null | head -1 | awk '{print $2}')" != "$FC_VERSION" ]; then
		say "installing firecracker + jailer $FC_VERSION"
		fc_tgz=firecracker-$FC_VERSION-$FC_ARCH.tgz
		curl -fsSL --retry 5 --retry-all-errors --retry-delay 2 -o "$tmp/$fc_tgz" "https://github.com/firecracker-microvm/firecracker/releases/download/$FC_VERSION/$fc_tgz" ||
			die "could not download $fc_tgz (network?); rerun, or --no-vm to skip vm isolation"
		echo "$FC_SHA256  $tmp/$fc_tgz" | sha256sum -c --quiet - || die "$fc_tgz does not match its pinned sha256"
		tar -xzf "$tmp/$fc_tgz" -C "$tmp"
		install -m 0755 "$tmp/release-$FC_VERSION-$FC_ARCH/firecracker-$FC_VERSION-$FC_ARCH" "$PREFIX/bin/firecracker"
		install -m 0755 "$tmp/release-$FC_VERSION-$FC_ARCH/jailer-$FC_VERSION-$FC_ARCH" "$PREFIX/bin/jailer"
	fi
fi

# --- install ---------------------------------------------------------------------------------
say "installing qt, qtd ($TAG) into $PREFIX"
install -d "$PREFIX/bin" "$LIBDIR"
install -m 0755 "$tmp/pkg/qt" "$tmp/pkg/qtd" "$PREFIX/bin/"
install -m 0755 "$tmp/pkg/qt-agent" "$LIBDIR/qt-agent"
if [ -n "$VM" ]; then
	install -m 0644 "$tmp/pkg/vmlinux" "$LIBDIR/vmlinux"
fi
install -m 0644 "$tmp/pkg/qtd.service" /etc/systemd/system/qtd.service
getent group quarantine >/dev/null || groupadd --system quarantine
if [ -n "$USER_NAME" ] && [ "$USER_NAME" != root ]; then
	if id "$USER_NAME" >/dev/null 2>&1; then
		usermod -aG quarantine "$USER_NAME"
		say "added $USER_NAME to the quarantine group"
	else
		say "no user $USER_NAME: not added to the quarantine group"
	fi
fi
systemctl daemon-reload
systemctl enable qtd >/dev/null 2>&1
started=$(date +%s)
systemctl restart qtd
for _ in $(seq 60); do
	[ -S /run/quarantine/qtd.sock ] && qt ls >/dev/null 2>&1 && break
	sleep 0.5
done
systemctl is-active --quiet qtd || die "qtd did not start: journalctl -u qtd -n 30"
qt ls >/dev/null 2>&1 || die "qtd is running but does not answer: journalctl -u qtd -n 30"
iso=$(journalctl -u qtd --since "@$started" --no-pager -o cat 2>/dev/null | sed -n 's/.*backend ready.*isolation=\([a-z]*\).*/\1/p' | sort -u | paste -sd, -)
say "done: $("$PREFIX/bin/qtd" --version | head -1), isolation: ${iso:-unknown}"
cat <<EOF

  qtd is running (systemctl status qtd). Members of the quarantine group can use it:
  log out and back in (or run \`newgrp quarantine\`), then

    qt run alpine -- echo hello
    qt run https://github.com/owner/repo      # vet a repository

  Remote use: add QTD_FLAGS="--listen :7443" to /etc/default/qtd (see \`qtd remote\`).
EOF
