#!/usr/bin/env bash
# Integration run: exercise the adarga binary inside a clean ubuntu:24.04
# container (doctor, audit, apply --dry-run). Skips cleanly when Docker is
# unavailable or when ADARGA_SKIP_DOCKER is set to any non-empty value.
set -euo pipefail

cd "$(dirname "$0")/.."

if [[ "${ADARGA_SKIP_DOCKER:-}" != "" ]]; then
    echo "SKIP: ADARGA_SKIP_DOCKER is set; skipping Docker integration run"
    exit 0
fi

if ! command -v docker >/dev/null 2>&1; then
    echo "SKIP: docker not available; skipping Docker integration run"
    exit 0
fi

if ! docker info >/dev/null 2>&1; then
    echo "SKIP: docker daemon not reachable; skipping Docker integration run"
    exit 0
fi

# Build once on the host (CI runners have a Rust toolchain); the container
# only needs the binary. musl keeps the container dependency-free.
echo "==> Building release binary (musl target if available)"
if rustup target list --installed 2>/dev/null | grep -q x86_64-unknown-linux-musl; then
    cargo build --release --target x86_64-unknown-linux-musl
    BINARY="target/x86_64-unknown-linux-musl/release/adarga"
else
    cargo build --release
    BINARY="target/release/adarga"
fi

echo "==> Running adarga inside ubuntu:24.04"
docker run --rm -i \
    -v "$PWD/$BINARY:/usr/local/bin/adarga:ro" \
    ubuntu:24.04 bash -s <<'EOF'
set -euo pipefail

echo "--- whoami / os"
whoami
. /etc/os-release && echo "$PRETTY_NAME"

echo "--- doctor"
adarga doctor | head -20

echo "--- audit (exit 1 expected: fresh container is not hardened)"
set +e
adarga audit
AUDIT_CODE=$?
set -e
if [[ "$AUDIT_CODE" != 1 ]]; then
    echo "FAIL: expected audit exit code 1 on an unhardened container, got $AUDIT_CODE"
    exit 1
fi

echo "--- audit json output"
adarga audit --format json | python3 -c "import json,sys; data=json.load(sys.stdin); print('json ok,', len(data['records']), 'records')"

echo "--- apply --dry-run (exit 0, prints plan, changes nothing)"
adarga apply --dry-run | head -40
[[ -e /var/lib/adarga/runs ]] && { echo "FAIL: dry run must not create runs"; exit 1; }
echo "OK: no run directory created by dry run"

echo "--- rules list"
adarga rules list | tail -3

echo "INTEGRATION OK"
EOF

echo "==> Docker integration run passed"
