# Rule format and how to add a rule

Rules are declarative TOML documents embedded in the binary at build time
from `crates/adarga-cli/rules/*.toml`. The engine (`adarga-core`) interprets
them; **adding a rule must not require any Rust change**.

## Lifecycle

Every rule is processed in three phases:

1. **audit** — read-only checks; all must pass for the rule to be compliant.
2. **apply** — idempotent remediation actions (skipped entirely when the
   audit already passes, which is what makes `adarga apply` idempotent).
3. **verify** — re-checks after remediation (defaults to the audit checks
   when the rule defines no separate `verify`).

## Full schema (versioned, `schema = 1`)

```toml
schema = 1                      # required in practice; must match RULE_SCHEMA_VERSION
id = "area.name"                # stable, lowercase dot-separated
title = "Short human title"
description = "What the rule enforces and why; mention config keys."
severity = "low" | "medium" | "high"
requires_root = true            # default true
safe_in_container = true        # default true; false skips the rule inside containers
rollback_supported = true       # default true; false marks package/service effects
rollback = "What rollback restores."          # optional free text
platform = "Ubuntu 22.04 / 24.04 / 26.04"     # optional free text
preflight = "ssh_access"        # optional; reserved for ssh.hardening (see below)

[refs]
ens = "op.exp.8"                # ENS RD 311/2022 Anexo II code, or ""
cis = "audit_rules_sysadmin_actions"   # ComplianceAsCode CIS id, or ""
ccn_stic = ""                   # CCN-STIC 610-25 Anexo C section, verified or ""

[packages]
required = ["auditd"]           # rule targets a system with these
optional = ["openssh-server"]   # may be absent without failing

[params]                        # default parameters, overridable by profile & config
[params.ssh]
allow_users = []

[[audit.checks]]                # see check types below
type = "file_contains"
path = "/etc/ssh/sshd_config.d/00-hardening.conf"
all = ["PermitRootLogin no"]

[[apply.actions]]               # see action types below
type = "write_file"
path = "/etc/ssh/sshd_config.d/00-hardening.conf"
mode = "0600"
validate = { command = ["sshd", "-t"], mode = "after" }
content = """
PermitRootLogin no
"""

[[verify.checks]]               # optional; defaults to audit checks
type = "file_contains"
path = "/etc/ssh/sshd_config.d/00-hardening.conf"
all = ["PermitRootLogin no"]
```

## Check types (audit phase)

| Type | Fields | Passes when |
|------|--------|-------------|
| `command` | `argv`, `expect` | command runs and matches `expect` |
| `file_exists` | `path` | file exists |
| `file_contains` | `path`, `all`, `any` | every `all` pattern present (and one `any`, if given) |
| `file_mode` | `path`, `mode` | mode equals `mode` (octal string) |
| `file_owner` | `path`, `owner`, `group?` | owner (and group) match |
| `package_installed` | `name` | `dpkg-query` reports install ok installed |
| `service_active` | `name` | `systemctl is-active` is 0 |
| `service_enabled` | `name` | `systemctl is-enabled` is 0 |
| `ufw_status` | `incoming`, `outgoing` | `ufw status verbose` reports `Status: active` and the `Default:` line carries each direction with the expected value (an optional `routed` entry is accepted; matches elsewhere, inactive or unknown output and swapped directions fail) |
| `swap_report` | — | always (informational swap/encryption report) |

`expect` for `command` checks:

- `{ type = "exit_zero" }` (default; may be omitted)
- `{ type = "exit_non_zero" }` — for "must be inactive" probes
- `{ type = "output_contains", patterns = [...] }`
- `{ type = "output_lacks", pattern = "..." }`

## Action types (apply phase)

| Type | Fields | Notes |
|------|--------|-------|
| `install_packages` | `names`, `optional?` | `apt-get install -y`; `optional = true` tolerates failure with a warning |
| `write_file` | `path`, `content`, `mode`, `owner?`, `group?`, `validate?` | journal backup first; no-op when file already matches; optional validation |
| `command` | `argv`, `failure?`, `warning?`, `unless_service_active?`, `skipped_warning?` | `failure = "warn"` keeps noisy commands (freshclam) from failing the rule; `warning` prefixes that warning with what was not verified; `unless_service_active` skips the command and records `skipped_warning` when the named systemd service is active (never starting or stopping it) |
| `enable_service` | `name` | `systemctl enable --now` |
| `restart_service` | `name` | |
| `reload_service` | `name` | prefer reload over restart for sshd |
| `disable_service` | `name`, `if_present?` | skips absent units when `if_present = true` |
| `file_mode` | `path`, `mode` | |
| `file_owner` | `path`, `owner`, `group` | |

Every action accepts an optional guard: `when = "{{ firewall.trusted_interface != '' }}"`.
Guard expressions are minijinja templates that must render to `true`/`false`.

### File validation

`validate` on `write_file` protects dangerous configs:

- `mode = "before"`: the rendered candidate is written to a temporary file,
  the command runs with `{path}` bound to it, and the target is replaced only
  when validation passes. Use for sudoers: `validate = { command = ["visudo", "-cf", "{path}"], mode = "before" }`.
- `mode = "after"`: the file is installed, the command runs against the live
  system, and the journal backup is restored on failure. Use for sshd:
  `validate = { command = ["sshd", "-t"], mode = "after" }`.

Validator output is bounded and sanitized in the failure message. When a
`before` validator rejects the candidate because the host implementation is
incompatible (for example visudo-rs reporting `unknown setting` for
`log_input`/`log_output`), the engine reports an actionable
`validation incompatible` diagnosis naming the rejected settings, keeps the
full policy unchanged, installs nothing and never substitutes a different
validator.

### Provider guard (`[guard]`)

A rule may declare a provider guard so it never displaces another
implementation of the same function:

```toml
[guard]
provider_services = ["chrony", "ntp", "ntpsec", "openntpd"]
synchronized_argv = ["timedatectl", "show", "-p", "NTPSynchronized", "--value"]
synchronized_value = "yes"
skip_message = "alternative NTP provider `{provider}` is active and the clock is synchronised; no configuration was changed"
conflict_message = "alternative NTP provider `{provider}` is active but clock synchronisation could not be verified; nothing was applied"
```

The engine probes `provider_services` read-only. When one is active it never
writes configuration or starts/stops services: if `synchronized_argv`
confirms `synchronized_value` the rule is **skipped** with `skip_message`
(never reported as a pass of the specific policy); otherwise it **fails**
with `conflict_message` and the sanitized cause from the probe. A detected
provider alone is never treated as verified synchronisation.

## Pre-flight safety flow

`preflight = "ssh_access"` is an optional rule field reserved for
`ssh.hardening` (validation rejects it on any other rule id). It guards the
rule against locking the operator out of the host:

- It runs **before** the rule's mutating actions and only on mutating
  routes (`apply` without `--dry-run`); `audit` and `apply --dry-run` stay
  read-only and never invoke it.
- It fails closed. On every mutating route, including non-interactive runs
  (`--yes`, `--only`, `--non-interactive`, no TTY), the rule is not applied
  — no drop-in written, no sshd reload — unless the operator selected a
  non-root account with sudo, that account has a usable public key, the
  effective OpenSSH configuration (`sshd -T`) allows public key
  authentication, the effective `AuthorizedKeysFile` can be resolved (`none`
  or unsupported expansions fail closed instead of guessing a default), and
  `AllowUsers` does not exclude the account (also checked against
  `[ssh] allow_users`; an `account@origin` entry is not accepted by name
  alone because adarga cannot validate the origin). The operator must also
  explicitly confirm a new key-only, non-multiplexed SSH session plus sudo
  from another terminal.
- Interactive `apply` guides the flow: account selection, reusing an existing
  public key, or showing how to enroll one (`ssh-copy-id` from the client or
  explicit console commands run as the account itself). adarga never installs
  keys as root and never chmods account-controlled directories; it only reads
  the effective authorized keys file to check for a usable public key. When
  the key is not ready the operator can skip the rule or cancel the run; the
  verification command is printed before the confirmation question.
- Non-interactive runs pass `--ssh-access-user <account>` and
  `--ssh-access-confirmed`; the confirmation is a human statement, because
  adarga cannot verify a remote login itself.
- After the reload, repeat the verification from another terminal before
  closing the original session; recovery on failure is `adarga rollback
  --run <run-id>` from the provider console (or removing the drop-in and
  reloading sshd by hand).

## Templates

File contents, paths, command argv elements and check patterns are
[minijinja](https://github.com/mitsuhiko/minijinja) templates over the
resolved parameter table. Undefined variables are errors, so typos fail
loudly. Common filters: `join(sep)` (positional: `{{ list | join(' ') }}`).

Parameter resolution order (later wins):

1. rule defaults (`[params]` in the rule)
2. profile overlays (`rule_params` in the profile TOML)
3. host config (`/etc/adarga/config.toml` or `--config`)

## Standards references policy

- `refs.ens`: use only verified codes from Real Decreto 311/2022 Anexo II
  (see the list in the repo README); never reuse mappings from older internal
  checklists.
- `refs.cis`: use only identifiers verified in the public
  [ComplianceAsCode](https://github.com/ComplianceAsCode/content) repository
  (`products/ubuntu2404` or `ubuntu2204`, `cis_level1_server` /
  `cis_level2_server`); leave empty when unverified; never claim a 26.04 id.
- `refs.ccn_stic`: section-level reference from CCN-STIC 610-25 Anexo C as
  supplied by the owner; leave empty where the section is NOT FOUND; never
  invent a section number.
- Keep the description self-explanatory: mention the config keys the rule
  consumes and any caveats (e.g. profile-limited CCN sections).

## Steps to add a rule

1. Create `crates/adarga-cli/rules/<id>.toml` following the schema above.
2. Verify the `refs` policy for every standard you cite.
3. Make the audit checks precise: they must fail when the hardening is
   absent and pass after a real remediation.
4. Make the apply actions idempotent: `write_file` no-ops when the rendered
   content matches; guard commands that would always mutate.
5. Add a `rollback` note; mark `rollback_supported = false` when the
   remediation includes package installs or firewall/service state that
   rollback cannot undo.
6. Run `cargo test` — the CLI test suite parses every embedded rule, checks
   id uniqueness, validates the ENS/CIS/CCN-STIC reference policy, and
   renders every template against a sample config.
7. Consider whether the rule needs a profile override in
   `crates/adarga-cli/profiles/container-host.toml` (e.g. module blacklists,
   `ip_forward`).
8. Document the rule in the README rule table.
