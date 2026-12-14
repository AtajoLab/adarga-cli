#!/usr/bin/env bash
# Integration run: exercise the adarga binary inside a clean ubuntu:24.04
# container (doctor, audit, apply --dry-run). Skips cleanly when Docker is
# unavailable or when ADARGA_SKIP_DOCKER is set to any non-empty value.
set -euo pipefail

cd "$(cd "$(dirname "$0")" && pwd)/../.."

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
adarga doctor >/dev/null
[[ $? == 0 ]] || { echo "FAIL: doctor exit code $?"; exit 1; }

echo "--- doctor json output (same shape as before)"
adarga doctor --format json > /tmp/doctor.json
grep -q '^\[' /tmp/doctor.json || { echo "FAIL: doctor json must be an array"; exit 1; }
grep -q '"label"' /tmp/doctor.json
grep -q '"value"' /tmp/doctor.json

echo "--- audit (exit 1 expected: fresh container is not hardened)"
set +e
adarga audit
AUDIT_CODE=$?
set -e
if [[ "$AUDIT_CODE" != 1 ]]; then
    echo "FAIL: expected audit exit code 1 on an unhardened container, got $AUDIT_CODE"
    exit 1
fi

echo "--- audit text output is table-shaped, summary and next step present"
adarga audit > /tmp/audit.txt || [[ $? == 1 ]]
grep -q 'RULE' /tmp/audit.txt
grep -q 'Summary:' /tmp/audit.txt
grep -q 'need attention' /tmp/audit.txt
grep -q 'Next step:' /tmp/audit.txt

echo "--- audit non-TTY output carries no ANSI colour (plain when piped)"
# Match a literal ESC followed by '[' (an ANSI escape sequence start).
if grep -q $'\033'\\[ /tmp/audit.txt; then
    echo "FAIL: piped audit output contains ANSI escapes"
    exit 1
fi

echo "--- NO_COLOR is honoured on a TTY-less run"
NO_COLOR=1 adarga audit > /tmp/audit-nocolor.txt || [[ $? == 1 ]]
if grep -q $'\033'\\[ /tmp/audit-nocolor.txt; then
    echo "FAIL: NO_COLOR audit output contains ANSI escapes"
    exit 1
fi

echo "--- audit json output (parity with previous versions)"
# audit exits 1 when any rule fails (expected on a fresh container); the
# JSON payload itself must be complete and unchanged in shape.
adarga audit --format json > /tmp/audit.json || [[ $? == 1 ]]
grep -q '^{' /tmp/audit.json || { echo "FAIL: audit json must be an object"; exit 1; }
grep -q '"profile": "base"' /tmp/audit.json
grep -q 'fail2ban.jails' /tmp/audit.json
grep -q '"records"' /tmp/audit.json

echo "--- apply --dry-run (exit 0, prints plan, changes nothing)"
adarga apply --dry-run > /tmp/plan.txt
[[ -e /var/lib/adarga/runs ]] && { echo "FAIL: dry run must not create runs"; exit 1; }
echo "OK: no run directory created by dry run"
grep -q 'banner.legal' /tmp/plan.txt
grep -q 'sudo.policy' /tmp/plan.txt
grep -q 'PLAN' /tmp/plan.txt
grep -q 'Dry-run plan (nothing was changed):' /tmp/plan.txt

echo "--- rules list"
adarga rules list | tail -3

echo "INTEGRATION OK"
EOF

echo "==> Docker integration run passed"
