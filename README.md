# adarga

Idempotent, standards-referenced Linux server hardening CLI, written in Rust.
`adarga` audits servers against ENS (Real Decreto 311/2022, Anexo II),
CCN-STIC 610-25 and CIS Ubuntu Linux Benchmark measures and applies the
corresponding remediations with a journal and rollback — one command instead
of a pile of hand-run scripts.

```text
adarga doctor              # read-only pre-flight report of the host
adarga audit               # run every audit check (never changes anything)
adarga apply --dry-run     # print the remediation plan
adarga apply               # audit, then an interactive rule checklist
adarga report --out report.html
```

## Install and run

The installer is published with every release and installs the latest
published version, verifying its SHA-256 before installing:

```sh
curl -fsSL https://github.com/AtajoLab/adarga-cli/releases/latest/download/install.sh | sudo sh
```

To install a specific version instead, use that release's installer:

```sh
curl -fsSL https://github.com/AtajoLab/adarga-cli/releases/download/v0.1.1/install.sh | sudo sh
```

Or build from source:

```sh
cargo install --git https://github.com/AtajoLab/adarga-cli adarga
```

Then run:

```sh
sudo adarga doctor
sudo adarga audit
sudo adarga apply
sudo adarga report --run <id> --format html
```

`apply` only changes what you select in the interactive checklist, and every run can be undone with `sudo adarga rollback --run <id>`.

## Why

The owner deploys Ubuntu servers for its applications and hardened each one by
hand with a shell script. That script had known defects: it aborted on noisy
commands, installed sudoers without validation, restarted sshd without
`sshd -t`, left one new backup file per day, and made audit rules immutable by
default. `adarga` replaces it with a controlled, idempotent, auditable CLI:

- **Declarative rules.** Rules are TOML documents embedded in the binary
  (`crates/adarga-cli/rules/*.toml`); the engine interprets them. Adding a
  rule requires no Rust changes.
- **Standards-first.** Every rule carries `refs` to the standards it
  implements: ENS measure codes (verified against the consolidated RD
  311/2022), CIS rule identifiers (only those verified in the public
  ComplianceAsCode repository for Ubuntu 24.04/22.04), and CCN-STIC 610-25
  Anexo C section references (section-level, supplied pending verification
  against the official PDF).
- **Safe by default.** `apply` audits first, shows an interactive checklist
  of non-compliant rules, snapshots every file into a run journal before
  touching it, validates sudo candidates with `visudo -cf` before installing
  and sshd changes with `sshd -t` after installing (restoring the backup on
  failure), and re-verifies each rule after remediation.
- **Evidence.** Each run produces a journal under `/var/lib/adarga/runs/`
  and an HTML/JSON report listing every rule with its standard references
  and result — suitable evidence for public-sector clients.

## Release assets

Static musl binaries for `x86_64` and `aarch64`, `.deb` packages and a
`SHA256SUMS` file are attached to each GitHub release by CI; a container
image is published to `ghcr.io/atajolab/adarga-cli`. See
[Releases](#releases) below.

## Update

`adarga` can update itself from the GitHub releases. Three commands:

```sh
adarga update --check   # report only: current and latest version
adarga update           # download, verify and replace the running binary
adarga update --undo    # restore the previous binary (kept as adarga.prev)
```

`adarga update` asks the GitHub API for the latest published release of
`AtajoLab/adarga-cli`, compares it with the running version and, when
newer, downloads the binary for this platform (Linux `x86_64` or
`aarch64`, the same assets and URLs as `install.sh`), verifies it against
the release `SHA256SUMS` and replaces the running executable atomically:
the new binary is written to a temporary file in the same directory,
made executable (`0755`) and renamed over the old one, which is kept as
`adarga.prev` next to it. A failed download, checksum mismatch or rename
never breaks the running binary and leaves no temporary files behind.
Updating a binary in a system location such as `/usr/local/bin` requires
root: run `sudo adarga update`. `--check` exits `0` when up to date,
`10` when a newer version exists and `1` on error; `--format json` prints
`{"current": "...", "latest": "...", "update_available": true}` and
`--version <tag>` installs a specific release instead of the latest
(which may be an older version: a deliberate downgrade). `--undo` swaps
the current binary with `adarga.prev`, so running it twice toggles back
and forth.

Integrity note: the update trusts the GitHub release origin only. The
binary and its `SHA256SUMS` come from the same release over HTTPS to
`github.com`/`api.github.com`, and no signatures are verified, so a
compromised release could serve a matching malicious pair — the trust
anchor is this repository's GitHub origin.

`update` needs network access; every call has a 10 second timeout, so an
offline server gets one clear error line and exit code `1` — never a
hang or a stack trace. The other commands (`audit`, `apply`, `verify`,
`rollback`, `report`, `rules`) never touch the network.

### New-version notice

`adarga doctor` shows a notice line when a newer release exists:

```
Update available: 0.2.0 (run: sudo adarga update)
```

To keep runs fast and offline-safe, the check runs at most once every
24 hours and caches the result in `<state-root>/update-check.json`
(world-readable; it contains only the latest version and the check
time). It is bounded to 3 seconds and never fails the command. Disable
either with the `ADARGA_NO_UPDATE_CHECK=1` environment variable or in
the configuration:

```toml
[update]
check = false
```

(For tests, `ADARGA_RELEASE_API_URL` and `ADARGA_RELEASE_DOWNLOAD_URL`
override the GitHub endpoints; they are not meant for production use.)

## Quick start

```sh
adarga                          # full-screen panel (audits, applies, rollbacks interactively)
adarga doctor                    # what kind of host is this?
adarga audit                     # what is non-compliant? (exit 1 if any rule fails)
adarga apply --dry-run           # what would change? nothing is written
adarga apply                     # interactive: pick rules with checkboxes, confirm
adarga apply --only sudo.policy  # non-interactive: apply one rule
adarga apply --yes               # non-interactive: apply every non-compliant rule
adarga verify                    # re-check rules applied by previous runs
adarga report --format html --out evidence.html
adarga rollback --run <run-id>   # undo a run's file changes
```

### The apply flow (interactive checklist)

`adarga apply` is never direct:

1. It runs the audit of the profile first.
2. It shows the non-compliant rules as a multi-select checklist (rule id,
   title, severity, ENS reference), sorted by category so related rules
   cluster. Every result is colour-coded and ends with a summary line
   and the exact next command to run.
3. It applies only the confirmed selection, showing live per-rule
   progress (plan → act → verify) while the engine runs, then a result
   table. Rule changes are journalled and each applied rule is re-verified.
4. When stdin is not a TTY, the command degrades cleanly: it prints the
   non-compliant rules and exits, telling you to pass `--only <rule-id>`
   (repeatable) or `--yes`. `--dry-run` skips the selection entirely and
   prints the plan.

### SSH access safety pre-flight (`ssh.hardening`)

`ssh.hardening` disables root login and password authentication. On a real
incident, running it without a verified non-root key locked the operator out
of the server as soon as the original session closed. Because of that, the
rule carries `preflight = "ssh_access"`: before the drop-in is written or
sshd is reloaded, adarga proves that a non-root account with sudo can still
log in with a public key.

Interactive `apply` guides the flow:

1. **Choose the account.** Only non-root accounts with sudo and a login shell
   are offered; `root` is never offered.
2. **Have a public key for that account.** You can reuse an existing key from
   that account's `authorized_keys`, or let adarga show you how to enroll one.
   **adarga never writes key files as root and never changes permissions on
   account-controlled paths.** Enrollment is done by you, either from the
   client while SSH access still exists, or from the provider console running
   the commands as the account itself:

   ```sh
   # From the client (still has SSH access via password or root):
   ssh-keygen -t ed25519 -a 64 -C "adarga ssh <account>@<server>" -f ~/.ssh/id_ed25519_adarga
   ssh-copy-id -i ~/.ssh/id_ed25519_adarga.pub <account>@<server>

   # Or from the provider console, as the account itself:
   sudo -iu <account>
   install -d -m 700 ~/.ssh
   cat >> ~/.ssh/authorized_keys   # paste the public key line, then Ctrl-D
   chmod 600 ~/.ssh/authorized_keys
   ```

   The private key never leaves the client. adarga only reads the effective
   `AuthorizedKeysFile` to check that a usable public key is present; it never
   creates `~/.ssh`, rewrites `authorized_keys` or chmods account directories.
3. **If the key is not ready**, you can skip `ssh.hardening` (the remaining
   rules still apply) or cancel the whole run. Nothing has been written yet.
4. **Local requirements are checked**: account exists, non-root, login shell,
   sudo (`sudo`/`wheel`/`admin` group, sudoers rule, `/etc/sudoers.d/<account>`
   or `sudo -l -U <account>`), a usable public key, effective OpenSSH
   (`sshd -T`) reporting `PubkeyAuthentication yes`, an effective
   `AuthorizedKeysFile` that can be resolved (`none` or unsupported
   expansions such as `%U` fail closed instead of guessing a default), and
   `AllowUsers` — both the rule parameter `[ssh] allow_users` and the
   effective `sshd -T` value — not excluding the account. An entry such as
   `account@origin` is **not** accepted by name match alone: adarga cannot
   validate your origin, so it fails closed unless the plain account name is
   listed or you confirm access from that origin yourself. Missing
   requirements fail closed.
5. **Verify from another terminal.** Adarga prints a command that forces a
   NEW, key-only, non-multiplexed SSH session and checks sudo, and asks you to
   confirm it:

   ```sh
   ssh -o PubkeyAuthentication=yes -o PreferredAuthentications=publickey \
       -o PasswordAuthentication=no -o KbdInteractiveAuthentication=no \
       -o IdentitiesOnly=yes -o ControlMaster=no -o ControlPath=none \
       -o ControlPersist=no -i ~/.ssh/id_ed25519_adarga \
       <account>@<server> 'sudo id -u'
   ```

   Expected output: `0`. **Human confirmation is not real verification:**
   adarga cannot open that remote session itself, so it only records your
   answer. The real verification is you running the command from another
   terminal while the original session stays open; if you cannot confirm it,
   the rule is not applied.

Non-interactive routes (`--yes`, `--only ssh.hardening`, `--non-interactive`,
no TTY) never prompt and never bypass the guard. They require both flags
below, and the same local requirements are checked:

```sh
adarga apply --yes --ssh-access-user operator --ssh-access-confirmed
```

Without `--ssh-access-user <account>` and `--ssh-access-confirmed` (human
confirmation of the test above), or when any local requirement is missing,
`ssh.hardening` fails safely: the drop-in is not written, sshd is not
reloaded, and the run exits with code 1. `audit` and `apply --dry-run` stay
read-only and never prompt or block.

**After the reload, before closing the original session:** run the same
verification command again from another terminal. Only close the original
session once the new key-only login plus sudo succeeds against the reloaded
sshd. If it fails, do not close the original session: recover from the
provider console with `sudo adarga rollback --run <run-id>` (restores the
previous drop-in, or removes it, and reloads sshd), or manually delete
`/etc/ssh/sshd_config.d/00-hardening.conf` and run `systemctl reload ssh`.

Limitations: the remote login test is a human confirmation, not a
verification performed by adarga; adarga does not enroll keys (use
`ssh-copy-id` from the client or the console commands as the account); an
`AllowUsers` entry restricted to `account@origin` cannot be validated and
fails closed; and `ssh.hardening` remains skipped inside containers
(`safe_in_container = false`).

## Terminal experience

adarga is a **hybrid terminal tool**: every command keeps a plain,
script-friendly text interface, and running `adarga` with no arguments
(or `adarga tui`) opens a full-screen panel that drives the same engine.
Nothing the panel does is a mock — audits, applies and rollbacks run
against the real system, on a background thread, with live progress.

Non-interactive behaviour is unchanged: `adarga audit --format json`,
`adarga apply --only <id>`, `adarga apply --yes` and
`adarga report --format text|json|html` keep the same flags, exit codes and
machine-readable output as before, and nothing writes to the alternate
screen buffer unless you open the panel.

### Reports (`adarga report`)

`adarga report` only reads the stored run manifest
(`<state-root>/runs/<id>/manifest.json`): it never runs commands or
inspects the current host, so a historical report reflects exactly what
the run recorded.

- **Interactive terminal (no `--format`, no `--out`)** — compact human
  English text that fits 80 columns and never emits ANSI escapes. The
  header carries the run, profile, readable date and clear counts;
  findings are ordered by severity, status and rule name with the
  recorded brief cause and a single safe read-only next step. `FIXED`
  rules that carry warnings are highlighted once without repeating the
  generic success line, and no success is inferred beyond the stored
  evidence. Raw validator output, temporary candidate paths, configuration
  fragments and ISO timestamps stay out of this view.
- **Redirects and pipes** — keep the historical `html` default.
- **`--format text|json|html`** — always respected. `json` keeps the
  manifest-compatible machine shape (backup contents stripped).
- **`--out <path>` without `--format`** — infers `.html`/`.htm`,
  `.txt`/`.text` or `.json` from the extension; any other extension keeps
  the previous `html` default.
- **`--verbose`** — adds standard references, ISO timestamps and the full
  check/command evidence (including raw validator output and temporary
  paths) to the text report. They stay out of the default terminal report
  and are always present in HTML and JSON.
- **HTML** — separates *Initial state (audit phase)*, *Changes (apply
  phase)*, *Final verification (verify phase)* and *Warnings (apply
  phase)* with labelled phases; a phase with no stored evidence says
  `Not recorded` instead of implying success. All dynamic values are
  sanitized and HTML-escaped.
- `NO_COLOR` is honoured (the text report emits no colour sequences at
  all) and no PDF output is produced.

### Verification limits and evidence scope

- `report` only re-renders what a run stored: it cannot prove the later
  state of the host, re-run a check or repair missing evidence. A phase
  with no stored evidence is labelled `Not recorded`.
- **ClamAV** verifies the package and the daemon service only. Signature
  freshness is never inferred from an active daemon, a previous download
  in history, a local `clamdscan --version` (ClamAV 1.5.5 reports only
  the local version when the `VERSION` command is disabled) or the
  `RELOAD is disabled` notice. When `freshclam` fails or is skipped
  because `clamav-freshclam` is already active, the run and the report
  state explicitly that signature freshness was **NOT verified** without
  claiming the database is current, stale or blocked. `freshclam` is
  never launched concurrently with an active updater and log permissions
  are never changed by this rule.
- **Time sync** never displaces another provider: when `chrony`, `ntp`,
  `ntpsec` or `openntpd` is active, no configuration is written and no
  service is started. The rule is skipped only when the clock is proven
  synchronised; an active provider alone is not proof and an unknown or
  unsynchronised clock fails with the recorded cause.
- **sudo** validation keeps the full policy. An incompatible host
  validator (for example `visudo-rs` rejecting `log_input`/`log_output`)
  fails with an actionable diagnosis and installs nothing; the validator
  is never swapped and required settings are never dropped.
- **UFW** evaluates `Status: active` and the `Default:` line per direction
  in the C locale, tolerating an optional `routed` suffix; matches on
  other lines, an inactive status or swapped directions fail.
- **Test scope** — the repository's checks are hermetic (`MockSystem` and
  synthetic manifests) plus a disposable `ubuntu:26.04` container run.
  The container run skips the three rules marked `safe_in_container =
  false` (firewall, ClamAV, time sync), which are covered only by the
  isolated fixtures; none of these results is a statement about any
  particular server, and producing this change audits or modifies no
  host.

### Plain output

Every command prints tables and key/value sections with consistent
formatting:

- **Palette** — green for pass/success, red for fail/error, yellow for
  warning/skip, cyan for headings and commands, dim grey for secondary
  text. Severity is always a coloured label *and* a word (`high`,
  `medium`, `low`): colour is never the only signal.
- **Symbols** — `✔` pass/success, `✖` fail, `!` warning, `›` next step,
  `·` separator. They fall back to ASCII (`+`, `x`, `!`, `>`, `|`) when
  the locale is not UTF-8.
- **Summary first** — `adarga audit` leads with the summary (`Partial
  audit · 1 of 16 checked`, `N issues to review`, or `No rules checked`),
  then one concise line per rule with problems (fail/error) before
  correct rules, and a single next step that inspects the first problem.
- **Progress** — audits and applies show a live progress line while the
  engine runs (`Checking ssh.hardening`, `ssh.hardening (applying)`), only
  on a TTY; piped output stays clean.
- **Colours** — detected per terminal (truecolour, 256 colours, none) and
  disabled entirely when `NO_COLOR` is set or stdout is not a TTY.
- **Errors** — a short coloured sentence, a one-line cause, and a hint
  naming the command or file to look at. `--verbose` prints the full
  error chain.

### The panel (adarga / adarga tui)

A one-line header (`adarga` bold, a short breadcrumb, the real profile
right-aligned), a 2-cell margin, and a fixed contextual key footer — no
sidebar and no persistent tabs. Navigation is by depth: **Home** →
**Results / Rules / Runs / System details** → **Details** → **Preview**;
Escape steps back one level and always preserves selection, cursor and
filters. Cyan marks the focus and the primary key, `>` + bold marks the
selected item, red is fail/error, amber warning/skip, green pass.

- **Home** — a concise system line, the primary action `Run audit`
  (read-only, never changes anything), and the actions `Browse rules`,
  `Run history` and `System details`. Enter from Home runs the audit
  without confirmation; after an audit, `View results` becomes the first
  action with the summary underneath.
- **Results** — shown automatically when the audit finishes, no extra key.
  Headline (`N issues to review`, `Partial audit · X of Y checked`, or
  `No rules checked`), separate counts, and one line per rule (status,
  severity, title). From 110 columns the focused rule's detail is shown
  on the right behind a single vertical separator; below that width,
  Enter opens the detail.
- **Details** — title, id, severity and result, then `Finding` (the real
  evidence or “not checked yet”), `Planned change` (the real action and
  scope) and `References`, all word-wrapped with a scroll indicator.
  `p` opens the Preview.
- **Preview** — exact scope, known risks (requires root, container safety,
  rollback) and the possible changes; it says plainly that it is a
  description, not a simulation.
- **Runs** — recorded runs with their date, result and a confirmed
  rollback.

Applying is never triggered by Enter: it always goes through a summary and
an independent explicit confirmation whose default is to cancel (`No`), and
Esc cancels before anything starts. The confirmation never promises a generic
rollback: it reads the rule metadata of the real selection and visibly warns
when a rule requires manual rollback (including mixed selections), with
conservative wording when the metadata is unknown. The engine runs on a
background thread; quitting during a run asks for confirmation and always
waits for the worker. The terminal is always restored on exit, panic and
Ctrl-C.

Keys:

| Key | Action |
| --- | --- |
| `↑` `↓` or `j` `k` | move / scroll |
| `Enter` | select (Home) / open details (Results, Rules) / confirm |
| `Tab` | cycle the filter (category on Rules, Issues/All on Results) |
| `Space` | select a rule for apply |
| `/` | filter rules by text |
| `a` | run audit (Home) / apply the selection (confirmed) |
| `p` | preview a rule (Details) |
| `Esc` | back one level |
| `q` | quit (Home) |
| `?` | help overlay |

Text renderings of the main screens are committed under
[`docs/screens/`](docs/screens/) (regenerate with
`ADARGA_CAPTURE_SCREENS=1 cargo test -p adarga-cli`), and the real
pseudoterminal flow at 80x24 and 120x36 is covered by
[`tests/pty_smoke.sh`](tests/pty_smoke.sh). For example the Results screen
(fixture):

```text
adarga  Home / Audit
  1 issue to review
  1 fail · 1 skipped · 1 of 2 checked
  filter: All (Tab)
  > FAIL   high   OpenSSH server hardening drop-in
    SKIP   low    Legal warning banner
  ssh.hardening  1/2
```

## Safety model

- `audit` and `doctor` never change anything.
- `apply` without `--dry-run` still requires an explicit selection or
  confirmation; every file modification is preceded by a snapshot in the run
  journal under `/var/lib/adarga/runs/<run-id>/`.
- sudoers candidates are validated with `visudo -cf` on a temporary file
  before installation; sshd changes are validated with `sshd -t` after
  installation and restored from the journal backup when validation fails.
- `ssh.hardening` requires the `ssh_access` pre-flight on every mutating
  route before writing its drop-in or reloading sshd (see the SSH access
  safety pre-flight section above).
- `rollback` replays a run journal in reverse: restores files, removes files
  it created, and reverts service enable/disable state. Rules whose
  remediation cannot be undone (package installs, firewall state) are marked
  in the rule and reported as such.
- Mutating runs take an exclusive lock under the state root, so two `apply`
  processes cannot interleave.
- Exit codes: `0` all compliant / applied-and-verified, `1` any rule failed,
  `2` internal error.

## Configuration

Everything server-specific is a config value; nothing is hardcoded. Read
`/etc/adarga/config.toml` (override with `--config`):

```toml
[banner]
text = "Authorized access only. Activity is monitored and reported."

[firewall]
allowed_ports = [22, 80, 443]
trusted_interface = ""          # e.g. "docker0" on container hosts

[ssh]
allow_users = []                # e.g. ["ops"]; never hardcoded by adarga

[fail2ban]
banaction = "ufw"               # or "nftables"
backend = "systemd"
bantime = "10m"
findtime = "10m"
maxretry = 5

[sysctl]
ip_forward_off = true           # false on routers/container hosts

[timesync]
servers = ["ntp.ubuntu.com"]

[sudo]
iolog_dir = "/var/log/sudo-io"
timestamp_timeout = 15

[audit]
immutable = false               # -e 2 in audit rules; blocks later edits until reboot
```

Any key in the config file is usable in rule templates — adding a knob
requires no Rust changes.

## Rule format

See [docs/rules.md](docs/rules.md) for the full schema and how to add a rule.
Short form:

```toml
schema = 1
id = "ssh.hardening"
title = "OpenSSH server hardening drop-in"
description = "…"
severity = "high"

[refs]
ens = "op.acc.6"                    # ENS RD 311/2022 Anexo II measure code
cis = "sshd_disable_root_login"     # ComplianceAsCode CIS identifier
ccn_stic = ""                       # section-level reference, verified or empty

[[audit.checks]]
type = "file_contains"
path = "/etc/ssh/sshd_config.d/00-hardening.conf"
all = ["PermitRootLogin no"]

[[apply.actions]]
type = "write_file"
path = "/etc/ssh/sshd_config.d/00-hardening.conf"
mode = "0600"
validate = { command = ["sshd", "-t"], mode = "after" }
content = "PermitRootLogin no\n"
```

`adarga rules list` and `adarga rules show <id>` inspect the embedded set.

## Standards references

- **ENS** — Real Decreto 311/2022 (Esquema Nacional de Seguridad), Anexo II
  measures. Rule mappings use only codes verified against the consolidated
  text (e.g. `op.exp.8` activity records, `op.exp.4` security updates,
  `mp.com.1` secure perimeter).
- **CCN-STIC 610-25** — "Perfilado de seguridad para distribuciones Linux",
  Anexo C (Ubuntu). References are section-level and pending verification
  against the official PDF; rules without a confirmed section leave the
  field empty.
- **CIS Ubuntu Linux Benchmark** — rule identifiers taken only from the
  public [ComplianceAsCode](https://github.com/ComplianceAsCode/content)
  repository (products `ubuntu2404`/`ubuntu2204`, profiles
  `cis_level1_server`/`cis_level2_server`). No identifier for 26.04 is
  claimed.

## Rule list (base profile, first version)

| Rule | Implements | ENS | CIS |
|------|------------|-----|-----|
| `updates.unattended_security` | unattended security upgrades | op.exp.4 | — |
| `firewall.ufw` | UFW perimeter, active with deny incoming/allow outgoing evaluated per direction, configurable ports | mp.com.1 | package_ufw_installed |
| `ssh.hardening` | sshd drop-in (no root login, keys only, limits, forwarding off) with `ssh_access` pre-flight | op.acc.6 | sshd_disable_root_login |
| `banner.legal` | legal banner on /etc/issue and /etc/issue.net | op.acc.2 | banner_etc_issue_cis |
| `kernel.disable_unused_modules` | disable unused filesystem/network modules | op.exp.2 | kernel_module_cramfs_disabled |
| `sysctl.hardening` | kernel runtime hardening (redirects, rp_filter, ASLR, ptrace…) | op.exp.2 | sysctl_net_ipv4_ip_forward |
| `limits.core_dumps` | disable user core dumps | op.exp.2 | disable_users_coredumps |
| `permissions.identity_files` | modes/owners of shadow, gshadow, passwd, group, sshd_config | mp.com.2 | file_permissions_etc_shadow |
| `auditd.watch_rules` | auditd watch rules (identity, sudoers, sshd, logins, modules, cron) | op.exp.8 | audit_rules_sysadmin_actions |
| `fail2ban.jails` | default + sshd jail, systemd backend, configurable banaction | op.mon.1 | — |
| `clamav.daemon` | ClamAV daemon; freshclam is advisory and its failure warns that signature freshness was not verified | op.exp.6 | — |
| `timesync.timesyncd` | systemd-timesyncd with configured NTP servers (skipped, with a stated reason, when a verified alternative provider is active) | op.exp.8 | service_timesyncd_configured |
| `services.disable_unused` | disable avahi-daemon, cups, rpcbind when present | op.exp.2 | service_cups_disabled |
| `sudo.policy` | sudo drop-in with use_pty, logging, timestamp_timeout, visudo-validated (incompatible validators fail without weakening the policy) | op.acc.2 | sudo_add_use_pty |
| `apparmor.enable` | AppArmor installed, loaded profiles in enforce/complain | mp.com.3 | all_apparmor_profiles_in_enforce_complain_mode |
| `swap.audit` | report swap existence and encryption (informational) | mp.si.3 | — |

The `container-host` profile extends `base`: keeps `ip_forward` enabled,
keeps `squashfs` loaded (snap tooling), and leaves the trusted interface to
the config. Rule 16 of the reference list (swap) is an audit-only rule, as
agreed; LUKS volume creation is a roadmap item.

## Releases

A version is produced automatically from merged pull requests:

1. PRs with Conventional Commit titles (`feat:`, `fix:`, …) are merged into
   `main`.
2. [release-please](https://github.com/googleapis/release-please) opens or
   updates a **release PR** that bumps the shared version in the workspace
   `Cargo.toml` and regenerates `CHANGELOG.md`.
3. Merging the release PR creates a `v<MAJOR>.<MINOR>.<PATCH>` tag and the
   GitHub Release notes.
4. The tag triggers the Release workflow, which builds static musl binaries
   for x86_64 and aarch64, packages them as `.deb` (`adarga_<version>_amd64`
   and `adarga_<version>_arm64`, binary at `/usr/local/bin/adarga`), computes
   `SHA256SUMS`, attaches all of them to the GitHub Release (re-running for
   the same tag updates the same release, never duplicating), and pushes a
   minimal container image to `ghcr.io/atajolab/adarga-cli` tagged with both
   the version (e.g. `0.1.1`) and `latest`. While the workflow runs, the
   release stays a **draft** without public files; it is published only at
   the end, after every asset (binaries, `.deb` packages, `SHA256SUMS`,
   `install.sh`) is validated, and only the highest released version may
   claim the `latest` container tag.

A tag created by release-please with the built-in `GITHUB_TOKEN` does
not start other workflows through `on: push` (GitHub prevents workflow
chaining through `GITHUB_TOKEN` events). The release-please workflow
therefore starts the Release workflow itself through the
`workflow_dispatch` API as soon as it creates a tag, so a merged release PR
publishes without manual steps or extra secrets. Tags pushed manually
(`git push origin v0.1.1`) trigger the Release workflow directly.

Install from a `.deb`:

```sh
sudo dpkg -i adarga_0.1.0_amd64.deb
```

Run the container image:

```sh
docker run --rm ghcr.io/atajolab/adarga-cli:latest doctor
docker run --rm -v /etc:/host-etc ghcr.io/atajolab/adarga-cli:latest audit --rules-dir /host-etc/adarga-rules
```

(The container image contains only the binary; auditing the host from a
container is limited to `--rules-dir` setups — prefer the `.deb`,
`install.sh` or `cargo install` on servers.)

## Roadmap

Planned for later versions (not in this one):

- LUKS-encrypted data volumes and swap (Anexo C.3.5 "Protección de
  dispositivos portátiles - cifrado del disco").
- PostgreSQL backups with age/rclone and restore commands.
- Application-level verification (e.g. HTTP security headers).
- CCN-STIC 610-25 Anexo C candidate topics, each with its section:
  - C.2.2 Identificación (one account per person, naming conventions).
  - C.2.3 Segregación de funciones y tareas (at least two sudo users, sudo
    group review).
  - C.2.5 Suspensión por no utilización (disable dormant accounts, 90 days
    recommended).
  - C.3.4 Protección de la integridad y la autenticidad.
  - C.3.6 / C.4.1 Control de acceso a dispositivos extraíbles.
  - C.4.3 Borrado y destrucción.
  - C.5.2 Retención de registros de actividad.
  - C.5.3 Bloqueo de sesión ante inactividad.
  - C.5.4.3 Protección de las claves criptográficas.
- The CCN-STIC 610-25 profile model (ENS baja/media/alta, Difusión
  Limitada, Información Clasificada — the guide states the chosen profile
  applies to the whole system) as an alternative profile axis.

## Development

```sh
cargo test                     # unit tests (no root needed; hermetic MockSystem)
cargo clippy --all-targets -- -D warnings
cargo fmt --check
tests/integration/run.sh       # Docker-based integration run (ubuntu:24.04)
```

Dependency policy: keep the set small and mainstream (`clap`, `serde`,
`toml`, `minijinja`, `dialoguer`, `anyhow`/`thiserror`, `include_dir`,
`time`, `libc`). Every dependency must be justifiable; prefer std and
hand-rolled solutions (the HTML report is hand-rolled for that reason).
`deny.toml` is not used yet; policy documented here instead.

## Contributing

Short guide in [CONTRIBUTING.md](CONTRIBUTING.md). Security reports:
[SECURITY.md](SECURITY.md). Third-party code policy:
[THIRD_PARTY.md](THIRD_PARTY.md).

## License

Apache-2.0. See [LICENSE](LICENSE) and the SPDX headers in source files.
