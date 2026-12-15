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
    -v "$PWD/crates/adarga-cli:/opt/adarga-src:ro" \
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
# audit exits 1 when any rule fails (expected on a fresh container); the
# JSON payload itself must be complete.
adarga audit --format json > /tmp/audit.json || [[ $? == 1 ]]
grep -q '"profile": "base"' /tmp/audit.json
grep -q 'fail2ban.jails' /tmp/audit.json

echo "--- apply --dry-run (exit 0, prints plan, changes nothing)"
adarga apply --dry-run > /tmp/plan.txt
[[ -e /var/lib/adarga/runs ]] && { echo "FAIL: dry run must not create runs"; exit 1; }
echo "OK: no run directory created by dry run"
grep -q "\[PLAN\] banner.legal" /tmp/plan.txt
grep -q "\[PLAN\] sudo.policy" /tmp/plan.txt

echo "--- rules list"
adarga rules list | tail -3

echo "--- ssh pre-flight: non-interactive apply fails safe without confirmation"
# Copy the embedded rules/profiles so the container stays isolated, and
# only lift safe_in_container so the mutating route reaches the pre-flight
# guard inside the container (the embedded rule keeps it skipped).
mkdir -p /tmp/adarga-rules/profiles
cp /opt/adarga-src/rules/*.toml /tmp/adarga-rules/
cp /opt/adarga-src/profiles/*.toml /tmp/adarga-rules/profiles/
sed -i 's/^safe_in_container = false$/safe_in_container = true/' /tmp/adarga-rules/ssh.hardening.toml
grep -q '^preflight = "ssh_access"$' /tmp/adarga-rules/ssh.hardening.toml

set +e
adarga --state-root /tmp/adarga-state apply --rules-dir /tmp/adarga-rules \
    --only ssh.hardening --yes --non-interactive > /tmp/ssh-guard.txt 2>&1
GUARD_CODE=$?
set -e
if [[ "$GUARD_CODE" != "1" ]]; then
    echo "FAIL: expected apply exit code 1 without ssh verification, got $GUARD_CODE"
    cat /tmp/ssh-guard.txt
    exit 1
fi
if [[ -e /etc/ssh/sshd_config.d/00-hardening.conf ]]; then
    echo "FAIL: ssh drop-in was written without verification confirmation"
    exit 1
fi
grep -q 'explicit confirmation' /tmp/ssh-guard.txt

set +e
adarga --state-root /tmp/adarga-state apply --rules-dir /tmp/adarga-rules \
    --only ssh.hardening --yes --non-interactive \
    --ssh-access-user operator --ssh-access-confirmed > /tmp/ssh-guard-account.txt 2>&1
GUARD_ACCOUNT_CODE=$?
set -e
if [[ "$GUARD_ACCOUNT_CODE" != "1" ]]; then
    echo "FAIL: expected apply exit code 1 with a missing operator account, got $GUARD_ACCOUNT_CODE"
    cat /tmp/ssh-guard-account.txt
    exit 1
fi
if [[ -e /etc/ssh/sshd_config.d/00-hardening.conf ]]; then
    echo "FAIL: ssh drop-in was written despite missing local requirements"
    exit 1
fi
if command -v sshd >/dev/null 2>&1 && systemctl is-active --quiet ssh 2>/dev/null; then
    echo "FAIL: ssh was reloaded despite the failed pre-flight"
    exit 1
fi
echo "OK: ssh pre-flight failed safe (no drop-in, no reload)"

echo "INTEGRATION OK"
EOF

echo "==> Docker integration run passed"
