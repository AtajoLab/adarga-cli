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
# ADARGA_INTEGRATION_PROFILE=dev builds the dev binary instead of a release
# binary, which cuts the largest CI cost; the default remains release so the
# version candidate keeps its optimized integration run.
echo "==> Building binary (profile: ${ADARGA_INTEGRATION_PROFILE:-release})"
if [ "${ADARGA_INTEGRATION_PROFILE:-release}" = "dev" ]; then
    cargo build
    BINARY="target/debug/adarga"
elif rustup target list --installed 2>/dev/null | grep -q x86_64-unknown-linux-musl; then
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

echo "--- audit text output is summary-first, problems first, next step present"
adarga audit > /tmp/audit.txt || [[ $? == 1 ]]
grep -q 'Summary:' /tmp/audit.txt
grep -q 'issues to review' /tmp/audit.txt
grep -q 'Next step:' /tmp/audit.txt
grep -q 'adarga rules show' /tmp/audit.txt

echo "--- non-TTY stdout carries no ESC byte at all (audit, dry-run, report)"
# Byte-level check: nothing may write ANSI or cursor-control sequences
# to a non-TTY stdout, not even an erase-line for the progress line.
if grep -q $'\033' /tmp/audit.txt; then
    echo "FAIL: piped audit output contains an ESC byte"
    exit 1
fi
adarga apply --dry-run > /tmp/plan-esc.txt
if grep -q $'\033' /tmp/plan-esc.txt; then
    echo "FAIL: piped apply --dry-run output contains an ESC byte"
    exit 1
fi


echo "--- NO_COLOR is honoured on a TTY-less run"
NO_COLOR=1 adarga audit > /tmp/audit-nocolor.txt || [[ $? == 1 ]]
if grep -q $'\033' /tmp/audit-nocolor.txt; then
    echo "FAIL: NO_COLOR audit output contains an ESC byte"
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

echo "--- apply --only (exit 0, journal created, rule applied)"
adarga apply --only banner.legal > /tmp/apply-only.txt
APPLY_ONLY_CODE=$?
if [[ "$APPLY_ONLY_CODE" != 0 ]]; then
    echo "FAIL: apply --only exited $APPLY_ONLY_CODE"
    exit 1
fi
[[ -d /var/lib/adarga/runs ]] || { echo "FAIL: apply --only must record a run journal"; exit 1; }
# The result table marks the applied rule FIXED and re-verified.
grep -q 'banner.legal' /tmp/apply-only.txt
grep -q 'FIXED' /tmp/apply-only.txt
grep -q 'Run journal:' /tmp/apply-only.txt
# Re-audit: the rule now passes (engine parity: apply results == audit).
adarga audit --only banner.legal > /tmp/audit-after.txt || [[ $? == 1 ]]
grep -q 'PASS' /tmp/audit-after.txt

echo "--- verify (re-checks the applied rule, exit 0)"
adarga verify > /tmp/verify.txt
VERIFY_CODE=$?
if [[ "$VERIFY_CODE" != 0 ]]; then
    echo "FAIL: verify exited $VERIFY_CODE after a successful apply"
    exit 1
fi

echo "--- report --format json (unchanged shape, no backup contents)"
RUN_ID=$(ls /var/lib/adarga/runs | head -1)
adarga report --run "$RUN_ID" --format json > /tmp/report.json
REPORT_CODE=$?
if [[ "$REPORT_CODE" != 0 ]]; then
    echo "FAIL: report --format json exited $REPORT_CODE"
    exit 1
fi
grep -q '^{' /tmp/report.json || { echo "FAIL: report json must be an object"; exit 1; }
grep -q "\"run_id\": \"$RUN_ID\"" /tmp/report.json
grep -q '"profile": "base"' /tmp/report.json
grep -q '"dry_run": false' /tmp/report.json
grep -q 'banner.legal' /tmp/report.json
# Sanitisation parity: backup contents are sanitised out of the report
# (the manifest stores them for rollback; the evidence report must not).
# A "content": null field is acceptable; actual content is not.
if grep -Eq '"content": "[^"]' /tmp/report.json; then
    echo "FAIL: report json must not include backup file contents"
    exit 1
fi
# Byte-level ESC check for the report output too (non-TTY stdout).
if grep -q $'\033' /tmp/report.json; then
    echo "FAIL: piped report output contains an ESC byte"
    exit 1
fi

echo "--- apply --yes (exit 0 or 1; some container rules cannot be remediated)"
set +e
adarga apply --yes > /tmp/apply-yes.txt
YES_CODE=$?
set -e
if [[ "$YES_CODE" != 0 && "$YES_CODE" != 1 ]]; then
    echo "FAIL: apply --yes exited $YES_CODE (expected 0 or 1)"
    exit 1
fi
# The run is journalled either way.
if [[ -z "$(ls /var/lib/adarga/runs | tail -1)" ]]; then
    echo "FAIL: apply --yes must record a run journal"
    exit 1
fi
grep -q 'Summary:' /tmp/apply-yes.txt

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
