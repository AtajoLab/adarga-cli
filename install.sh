#!/bin/sh
# adarga installer: downloads the right static binary for this machine
# from the AtajoLab/adarga-cli GitHub releases, verifies its SHA-256 and
# installs it to /usr/local/bin/adarga. Never writes anywhere else.
set -eu

REPO="AtajoLab/adarga-cli"
DEST="/usr/local/bin/adarga"
ASSET_BASE="https://github.com/${REPO}/releases"

log() {
    printf '%s\n' "$*"
}

fail() {
    printf 'install.sh: error: %s\n' "$*" >&2
    exit 1
}

usage() {
    log "usage: install.sh [--version <tag>] [--dest <path>]"
    log "  --version <tag>   release tag to install (e.g. v0.1.0); default: latest"
    log "  --dest <path>     install location; default: ${DEST}"
}

# --- argument parsing -------------------------------------------------------
VERSION="latest"
while [ $# -gt 0 ]; do
    case "$1" in
        --version)
            [ $# -ge 2 ] || fail "--version requires a value"
            VERSION="$2"
            shift 2
            ;;
        --dest)
            [ $# -ge 2 ] || fail "--dest requires a value"
            DEST="$2"
            shift 2
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            fail "unknown argument: $1 (try --help)"
            ;;
    esac
done

# --- dependencies -----------------------------------------------------------
command -v curl >/dev/null 2>&1 || fail "curl is required but not installed"
command -v sha256sum >/dev/null 2>&1 || fail "sha256sum is required but not installed"
command -v install >/dev/null 2>&1 || fail "install (coreutils) is required but not installed"

# --- architecture detection --------------------------------------------------
case "$(uname -s)-$(uname -m)" in
    Linux-x86_64)  TARGET="x86_64-unknown-linux-musl" ;;
    Linux-aarch64) TARGET="aarch64-unknown-linux-musl" ;;
    Linux-arm64)   TARGET="aarch64-unknown-linux-musl" ;;
    *) fail "unsupported platform: $(uname -s)-$(uname -m) (only Linux x86_64 and aarch64 have release binaries)" ;;
esac

# --- resolve the release ----------------------------------------------------
if [ "$VERSION" = "latest" ]; then
    # Follow the latest redirect; the final URL carries the tag.
    URL_BUNDLE="${ASSET_BASE}/latest/download"
    VERSION_LABEL="latest release"
else
    URL_BUNDLE="${ASSET_BASE}/download/${VERSION}"
    VERSION_LABEL="${VERSION}"
fi

TMPDIR_INST="$(mktemp -d 2>/dev/null || mktemp -d -t adarga)"
trap 'rm -rf "$TMPDIR_INST"' EXIT INT TERM

# The release must exist: /releases/latest/download/<file> redirects only
# when a release is published. Probe with the SHA256SUMS asset first.
SUMS_URL="${URL_BUNDLE}/SHA256SUMS"
if ! curl -fsSL -o "${TMPDIR_INST}/SHA256SUMS" "$SUMS_URL"; then
    if [ "$VERSION" = "latest" ]; then
        fail "no published release found for ${REPO} yet. Install from source instead:
    cargo install --git https://github.com/${REPO} adarga"
    else
        fail "release ${VERSION} does not exist for ${REPO} (no SHA256SUMS asset). Check https://github.com/${REPO}/releases"
    fi
fi

ASSET_NAME="adarga-${TARGET}"
BIN_URL="${URL_BUNDLE}/${ASSET_NAME}"

log "==> downloading ${ASSET_NAME} (${VERSION_LABEL})"
curl -fsSL -o "${TMPDIR_INST}/${ASSET_NAME}" "$BIN_URL" \
    || fail "cannot download ${BIN_URL}"

# --- verify -----------------------------------------------------------------
cd "$TMPDIR_INST"
EXPECTED="$(grep " ${ASSET_NAME}\$" SHA256SUMS | awk '{print $1}')"
[ -n "$EXPECTED" ] || fail "${ASSET_NAME} is not listed in SHA256SUMS of this release"
ACTUAL="$(sha256sum "${ASSET_NAME}" | awk '{print $1}')"
if [ "$ACTUAL" != "$EXPECTED" ]; then
    fail "checksum mismatch for ${ASSET_NAME}:
  expected: $EXPECTED
  actual:   $ACTUAL
The download may be corrupted or tampered with. Not installing."
fi
log "==> checksum verified ($ACTUAL)"

# --- install ----------------------------------------------------------------
# Only writes to the requested destination (default /usr/local/bin/adarga).
install -m 0755 "${TMPDIR_INST}/${ASSET_NAME}" "$DEST"
log "==> installed to ${DEST}"
"$DEST" --version
