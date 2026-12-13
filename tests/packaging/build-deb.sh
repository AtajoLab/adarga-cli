#!/usr/bin/env bash
# Build a .deb package for the adarga binary. Usage:
#   build-deb.sh <binary-path> <version> <arch>   arch: amd64|arm64
# Produces adarga_<version>_<arch>.deb in the current directory, installing
# the binary at /usr/local/bin/adarga.
set -euo pipefail

usage() {
    echo "usage: build-deb.sh <binary> <version> <amd64|arm64>" >&2
    exit 2
}

[ $# -eq 3 ] || usage
BINARY="$1"
VERSION="$2"
ARCH="$3"
case "$ARCH" in
    amd64|arm64) ;;
    *) usage ;;
esac
[ -f "$BINARY" ] || { echo "binary not found: $BINARY" >&2; exit 2; }

NAME="adarga"
PKGROOT="$(mktemp -d)"
trap 'rm -rf "$PKGROOT"' EXIT

install -D -m 0755 "$BINARY" "$PKGROOT/usr/local/bin/adarga"
# Directory modes in the package must be world-traversable.
chmod 0755 "$PKGROOT" "$PKGROOT/usr" "$PKGROOT/usr/local" "$PKGROOT/usr/local/bin"

mkdir -p "$PKGROOT/DEBIAN"
cat > "$PKGROOT/DEBIAN/control" <<EOF
Package: $NAME
Version: $VERSION
Section: admin
Priority: optional
Architecture: $ARCH
Maintainer: AtajoLab <atajolab@users.noreply.github.com>
Installed-Size: $(du -sk "$PKGROOT" | cut -f1)
Depends: libc6 (>= 2.39) | musl
Description: Idempotent, standards-referenced Linux server hardening CLI
 adarga audits servers against ENS (RD 311/2022 Anexo II), CCN-STIC 610-25
 and CIS Ubuntu measures and applies remediations with a journal and
 rollback. Static musl binary; no runtime dependencies on the server.
EOF

# Static binary: no runtime deps to declare strictly; keep depends minimal.
sed -i 's/^Depends: .*/Depends:/' "$PKGROOT/DEBIAN/control"

cat > "$PKGROOT/DEBIAN/postinst" <<'EOF'
#!/bin/sh
set -e
echo "adarga installed. Try: sudo adarga doctor"
exit 0
EOF
chmod 0755 "$PKGROOT/DEBIAN/postinst"

OUT="adarga_${VERSION}_${ARCH}.deb"
dpkg-deb --build --root-owner-group "$PKGROOT" "$OUT" >/dev/null
echo "$OUT"
