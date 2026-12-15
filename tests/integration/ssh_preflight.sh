#!/usr/bin/env bash
# Isolated end-to-end check of the ssh.hardening pre-flight guard against a
# real OpenSSH server inside an ubuntu:24.04 container:
#
#   * a new key-only, non-multiplexed SSH session plus sudo works BEFORE
#     hardening (the pre-condition the operator is asked to verify);
#   * non-interactive apply without --ssh-access-confirmed fails safe: exit 1,
#     no drop-in written, sshd not reloaded, SSH still works;
#   * an account without a usable public key fails safe the same way;
#   * an account without ~/.ssh at all fails safe without adarga creating the
#     directory, then enrolls a key following the offered console flow run as
#     the account itself and verifies a new key-only SSH session plus sudo;
#   * root is rejected even with --ssh-access-confirmed;
#   * with a confirmed non-root sudo account that has a key, apply writes the
#     drop-in, reloads sshd, and a NEW key-only SSH session plus sudo works
#     AFTER hardening while password and root login are refused.
#
# The rule copy used inside the container only lifts safe_in_container so the
# mutating route reaches the guard inside a container; everything else is the
# embedded ssh.hardening rule. Not wired into CI (installs packages in the
# container); run it locally with: tests/integration/ssh_preflight.sh
set -euo pipefail

if [[ "${ADARGA_SSH_PREFLIGHT_INNER:-}" == "1" ]]; then
    # ---- inside the isolated container ----------------------------------
    export DEBIAN_FRONTEND=noninteractive

    fail() { echo "FAIL: $*"; exit 1; }

    echo "--- installing isolated openssh-server and sudo"
    apt-get update -qq >/dev/null </dev/null
    apt-get install -y -qq openssh-server sudo openssh-client </dev/null >/dev/null 2>&1

    ssh-keygen -A >/dev/null
    mkdir -p /run/sshd
    chmod 0755 /run/sshd

    useradd -m -s /bin/bash -G sudo deploy
    useradd -m -s /bin/bash -G sudo nokey
    useradd -m -s /bin/bash -G sudo fresh
    printf 'deploy ALL=(ALL) NOPASSWD:ALL\n' > /etc/sudoers.d/90-deploy-test
    printf 'fresh ALL=(ALL) NOPASSWD:ALL\n' > /etc/sudoers.d/90-fresh-test
    chmod 0440 /etc/sudoers.d/90-deploy-test /etc/sudoers.d/90-fresh-test

    ssh-keygen -t ed25519 -N '' -C "adarga isolated test" -f /root/client_key >/dev/null
    install -d -m 0700 -o deploy -g deploy /home/deploy/.ssh
    install -m 0600 -o deploy -g deploy /root/client_key.pub /home/deploy/.ssh/authorized_keys
    # nokey intentionally has no authorized_keys.
    # fresh intentionally has no ~/.ssh directory at all.

    # systemctl shim: there is no systemd inside the container; `reload ssh`
    # sends SIGHUP to the real sshd and `is-active ssh` reports real state.
    cat > /usr/local/bin/systemctl <<'SH'
#!/usr/bin/env bash
set -euo pipefail
case "${1:-}" in
    reload)
        [[ "${2:-}" == "ssh" ]] || exit 1
        [[ -f /run/sshd.pid ]] || exit 1
        kill -HUP "$(cat /run/sshd.pid)"
        echo "reload" >> /tmp/reload.log
        ;;
    is-active)
        [[ -f /run/sshd.pid ]] && kill -0 "$(cat /run/sshd.pid)"
        ;;
    *)
        echo "unsupported systemctl shim call: $*" >&2
        exit 1
        ;;
esac
SH
    chmod 0755 /usr/local/bin/systemctl

    grep -q '^Include /etc/ssh/sshd_config.d/\*.conf' /etc/ssh/sshd_config \
        || fail "Ubuntu sshd_config does not include sshd_config.d"
    /usr/sbin/sshd </dev/null
    sleep 0.5
    [[ -f /run/sshd.pid ]] || fail "sshd did not start"

    # A new SSH connection that forces public key auth, disables multiplexing
    # and runs sudo: the command shape adarga asks the operator to run.
    # -n keeps ssh from reading this script's stdin.
    ssh_verify() {
        local account="$1"
        local key="${2:-/root/client_key}"
        ssh -n -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
            -o LogLevel=ERROR \
            -o PubkeyAuthentication=yes -o PreferredAuthentications=publickey \
            -o PasswordAuthentication=no -o KbdInteractiveAuthentication=no \
            -o IdentitiesOnly=yes -o ControlMaster=no -o ControlPath=none \
            -o ControlPersist=no -i "$key" \
            "$account@127.0.0.1" 'sudo id -u'
    }

    # Rules copy with only safe_in_container lifted so the mutating route
    # enters the guard inside the container.
    mkdir -p /tmp/rules/profiles
    cp /opt/adarga-src/rules/*.toml /tmp/rules/
    cp /opt/adarga-src/profiles/*.toml /tmp/rules/profiles/
    sed -i 's/^safe_in_container = false$/safe_in_container = true/' /tmp/rules/ssh.hardening.toml
    grep -q '^preflight = "ssh_access"$' /tmp/rules/ssh.hardening.toml || fail "preflight missing"
    grep -q '^safe_in_container = true$' /tmp/rules/ssh.hardening.toml || fail "container flag not lifted"

    DROP_IN=/etc/ssh/sshd_config.d/00-hardening.conf
    run_apply() {
        adarga --state-root /tmp/adarga-state apply --rules-dir /tmp/rules \
            --only ssh.hardening --yes --non-interactive "$@" </dev/null
    }

    echo "--- before hardening: real new key-only SSH session plus sudo"
    out="$(ssh_verify deploy)"
    [[ "$out" == "0" ]] || fail "pre-hardening SSH verification returned '$out'"

    echo "--- non-interactive without verification fails safe and does not touch the drop-in"
    set +e
    run_apply > /tmp/no-confirm.txt 2>&1
    code=$?
    set -e
    [[ "$code" == "1" ]] || { cat /tmp/no-confirm.txt; fail "expected exit 1 without confirmation, got $code"; }
    grep -q 'explicit confirmation' /tmp/no-confirm.txt || { cat /tmp/no-confirm.txt; fail "missing explicit confirmation message"; }
    [[ ! -e "$DROP_IN" ]] || fail "drop-in was written without confirmation"
    [[ ! -e /tmp/reload.log ]] || fail "sshd was reloaded without confirmation"
    out="$(ssh_verify deploy)"
    [[ "$out" == "0" ]] || fail "SSH broke after failed no-confirmation apply"

    echo "--- account without a usable public key fails safe and does not touch the drop-in"
    set +e
    run_apply --ssh-access-user nokey --ssh-access-confirmed > /tmp/nokey.txt 2>&1
    code=$?
    set -e
    [[ "$code" == "1" ]] || { cat /tmp/nokey.txt; fail "expected exit 1 for a key-less account, got $code"; }
    grep -q 'no usable public key' /tmp/nokey.txt || { cat /tmp/nokey.txt; fail "missing missing-key message"; }
    [[ ! -e "$DROP_IN" ]] || fail "drop-in was written for a key-less account"
    [[ ! -e /tmp/reload.log ]] || fail "sshd was reloaded for a key-less account"
    out="$(ssh_verify deploy)"
    [[ "$out" == "0" ]] || fail "SSH broke after failed key-less apply"

    echo "--- root is rejected even with confirmation"
    set +e
    run_apply --ssh-access-user root --ssh-access-confirmed > /tmp/root.txt 2>&1
    code=$?
    set -e
    [[ "$code" == "1" ]] || { cat /tmp/root.txt; fail "expected exit 1 for root, got $code"; }
    grep -q 'excluded' /tmp/root.txt || { cat /tmp/root.txt; fail "missing root-excluded message"; }
    [[ ! -e "$DROP_IN" ]] || fail "drop-in was written for root"
    [[ ! -e /tmp/reload.log ]] || fail "sshd was reloaded for root"

    echo "--- account without ~/.ssh fails safe and the drop-in is not touched"
    [[ ! -e /home/fresh/.ssh ]] || fail "fresh must start without ~/.ssh"
    set +e
    run_apply --ssh-access-user fresh --ssh-access-confirmed > /tmp/no-ssh-dir.txt 2>&1
    code=$?
    set -e
    [[ "$code" == "1" ]] || { cat /tmp/no-ssh-dir.txt; fail "expected exit 1 for an account without ~/.ssh, got $code"; }
    grep -q 'no usable public key' /tmp/no-ssh-dir.txt || { cat /tmp/no-ssh-dir.txt; fail "missing missing-key message for the account without ~/.ssh"; }
    [[ ! -e "$DROP_IN" ]] || fail "drop-in was written for an account without ~/.ssh"
    [[ ! -e /tmp/reload.log ]] || fail "sshd was reloaded for an account without ~/.ssh"
    [[ ! -e /home/fresh/.ssh ]] || fail "adarga must not create ~/.ssh as root"
    out="$(ssh_verify deploy)"
    [[ "$out" == "0" ]] || fail "SSH broke after failed account-without-.ssh apply"

    echo "--- enroll fresh following the offered console flow, run as the account itself"
    ssh-keygen -t ed25519 -N '' -C "adarga isolated fresh" -f /root/fresh_key >/dev/null
    # The interactive flow prints exactly these lines under `sudo -iu <account>`;
    # here they are executed as fresh, never by adarga as root.
    sudo -iu fresh bash -lc 'install -d -m 700 ~/.ssh'
    cat /root/fresh_key.pub | sudo -iu fresh bash -lc 'cat >> ~/.ssh/authorized_keys'
    sudo -iu fresh bash -lc 'chmod 600 ~/.ssh/authorized_keys'
    [[ "$(stat -c '%U %a' /home/fresh/.ssh)" == "fresh 700" ]] || fail "~/.ssh is not owned by fresh with mode 700"
    [[ "$(stat -c '%U %a' /home/fresh/.ssh/authorized_keys)" == "fresh 600" ]] || fail "authorized_keys is not owned by fresh with mode 600"
    out="$(ssh_verify fresh /root/fresh_key)"
    [[ "$out" == "0" ]] || fail "pre-hardening fresh SSH verification returned '$out'"

    echo "--- confirmed non-root sudo account with a key applies, reloads and SSH still works"
    set +e
    run_apply --ssh-access-user fresh --ssh-access-confirmed > /tmp/applied.txt 2>&1
    code=$?
    set -e
    [[ "$code" == "0" ]] || { cat /tmp/applied.txt; fail "expected exit 0 for the valid case, got $code"; }
    [[ -e "$DROP_IN" ]] || fail "drop-in was not written"
    grep -q '^PermitRootLogin no$' "$DROP_IN" || fail "drop-in missing PermitRootLogin no"
    grep -q '^reload$' /tmp/reload.log || fail "sshd was not reloaded"
    out="$(ssh_verify fresh /root/fresh_key)"
    [[ "$out" == "0" ]] || fail "post-hardening fresh SSH verification returned '$out'"
    out="$(ssh_verify deploy)"
    [[ "$out" == "0" ]] || fail "post-hardening deploy SSH verification returned '$out'"

    echo "--- after hardening: effective OpenSSH state, password and root login are refused"
    sshd -T > /tmp/effective-sshd.txt
    grep -q '^permitrootlogin no$' /tmp/effective-sshd.txt || fail "effective sshd still allows root login"
    grep -q '^passwordauthentication no$' /tmp/effective-sshd.txt || fail "effective sshd still allows passwords"
    grep -q '^pubkeyauthentication yes$' /tmp/effective-sshd.txt || fail "effective sshd disabled public keys"
    set +e
    ssh -n -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR \
        -o PubkeyAuthentication=no -o PreferredAuthentications=password -o BatchMode=yes \
        -o ConnectTimeout=5 deploy@127.0.0.1 true > /dev/null 2>&1
    password_code=$?
    ssh -n -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR \
        -o PubkeyAuthentication=yes -o PreferredAuthentications=publickey -o IdentitiesOnly=yes \
        -o ControlMaster=no -o ControlPath=none -i /root/client_key \
        -o ConnectTimeout=5 root@127.0.0.1 true > /dev/null 2>&1
    root_code=$?
    set -e
    [[ "$password_code" != "0" ]] || fail "password authentication still works after hardening"
    [[ "$root_code" != "0" ]] || fail "root login still works after hardening"

    echo "ISOLATED SSH PREFLIGHT OK"
    exit 0
fi

# ---- host side -----------------------------------------------------------
cd "$(cd "$(dirname "$0")" && pwd)/../.."

if [[ "${ADARGA_SKIP_DOCKER:-}" != "" ]]; then
    echo "SKIP: ADARGA_SKIP_DOCKER is set; skipping isolated ssh pre-flight run"
    exit 0
fi
if ! command -v docker >/dev/null 2>&1 || ! docker info >/dev/null 2>&1; then
    echo "SKIP: docker not available; skipping isolated ssh pre-flight run"
    exit 0
fi

BINARY="${ADARGA_BINARY:-target/debug/adarga}"
if [[ ! -x "$BINARY" ]]; then
    cargo build
fi

docker run --rm \
    -e ADARGA_SSH_PREFLIGHT_INNER=1 \
    -v "$PWD/$BINARY:/usr/local/bin/adarga:ro" \
    -v "$PWD/crates/adarga-cli:/opt/adarga-src:ro" \
    -v "$PWD/tests/integration/ssh_preflight.sh:/opt/inner.sh:ro" \
    ubuntu:24.04 bash /opt/inner.sh
echo "==> Isolated ssh pre-flight run passed"
