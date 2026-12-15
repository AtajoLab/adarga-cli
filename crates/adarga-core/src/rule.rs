// SPDX-License-Identifier: Apache-2.0
//! Declarative rule schema and TOML parser.
//!
//! Rules are versioned TOML documents embedded in the binary. The engine
//! interprets them; adding a rule must not require Rust changes.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

/// Schema version of the rule format understood by this build.
pub const RULE_SCHEMA_VERSION: u32 = 1;

/// Errors produced while parsing or validating a rule document.
#[derive(Debug, thiserror::Error)]
pub enum RuleError {
    #[error("invalid rule `{id}`: {message}")]
    Invalid { id: String, message: String },
    #[error("failed to parse rule TOML: {0}")]
    Toml(#[from] toml::de::Error),
}

impl RuleError {
    fn new(id: &str, message: impl Into<String>) -> Self {
        Self::Invalid {
            id: id.to_string(),
            message: message.into(),
        }
    }
}

/// Rule severity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Low,
    Medium,
    High,
}

impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Severity::Low => "low",
            Severity::Medium => "medium",
            Severity::High => "high",
        }
    }
}

/// Standards references for a rule. Fields are left empty when the mapping
/// has not been verified against the corresponding standard.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Refs {
    /// ENS (Real Decreto 311/2022, Anexo II) measure code, e.g. `op.exp.8`.
    #[serde(default)]
    pub ens: String,
    /// CIS benchmark identifier as it exists in the public
    /// ComplianceAsCode repository (e.g. `sshd_disable_root_login`).
    #[serde(default)]
    pub cis: String,
    /// CCN-STIC 610-25 reference. Empty until the owner supplies the PDFs;
    /// section numbers are never fabricated.
    #[serde(default)]
    pub ccn_stic: String,
}

/// Packages involved in a rule. `optional` packages may be absent without
/// the rule failing (the rule adapts if the tool is genuinely unavailable).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Packages {
    #[serde(default)]
    pub required: Vec<String>,
    #[serde(default)]
    pub optional: Vec<String>,
}

/// Read-only audit check.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Check {
    /// Run a command; the check passes when the exit status and output
    /// match `expect`.
    Command {
        argv: Vec<String>,
        #[serde(default)]
        expect: CommandExpect,
    },
    /// The file must exist.
    FileExists { path: String },
    /// The file must contain every string in `all` and, when `any` is set,
    /// at least one string in `any`.
    FileContains {
        path: String,
        #[serde(default)]
        all: Vec<String>,
        #[serde(default)]
        any: Vec<String>,
    },
    /// The file must have exactly this permission mode (octal, e.g. `0600`).
    FileMode { path: String, mode: String },
    /// The file must be owned by `owner` (and `group`, when set).
    FileOwner {
        path: String,
        owner: String,
        #[serde(default)]
        group: Option<String>,
    },
    /// The Debian package must be installed.
    PackageInstalled { name: String },
    /// The systemd service must be active.
    ServiceActive { name: String },
    /// The systemd service must be enabled at boot.
    ServiceEnabled { name: String },
    /// Run one command per element of the list parameter; every invocation
    /// must pass `expect`. Renders each argv with the element bound to
    /// `item` (accessed as `item` in templates). Shell-free by design.
    CommandEach {
        argv_template: Vec<String>,
        /// Dotted path into the parameter table, e.g. `firewall.allowed_ports`.
        list: String,
        #[serde(default)]
        expect: CommandExpect,
    },
    /// UFW policy check: runs `ufw status verbose`, requires
    /// `Status: active` and evaluates each default direction on the
    /// `Default:` line itself (an optional `routed` entry is tolerated).
    /// Matches elsewhere in the output, inactive or unknown output and
    /// swapped directions all fail.
    UfwStatus {
        /// Expected incoming default, e.g. `deny`.
        incoming: String,
        /// Expected outgoing default, e.g. `allow`.
        outgoing: String,
    },
    /// Informational swap audit: reports swap entries and whether they look
    /// encrypted. Never changes anything and always passes; the detail
    /// message carries the findings.
    SwapReport {},
}

/// Pass criteria for a `Check::Command`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum CommandExpect {
    /// Exit status 0 (default; written as `expect = { type = "exit_zero" }`
    /// or simply omitted).
    #[default]
    ExitZero,
    /// Exit status 0 and stdout contains every pattern.
    OutputContains { patterns: Vec<String> },
    /// Exit status 0 and stdout does not contain `pattern`.
    OutputLacks { pattern: String },
    /// Exit status is not 0. Used for "must be inactive/absent" probes
    /// such as `systemctl is-active --quiet <service>`.
    ExitNonZero,
}

/// Idempotent remediation action. Every variant accepts an optional
/// `when` guard (a template expression rendering to `true`/`false`);
/// guarded-out actions are skipped.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Action {
    /// Install packages. `optional` packages tolerate absence.
    InstallPackages {
        names: Vec<String>,
        #[serde(default)]
        optional: bool,
        #[serde(default)]
        when: Option<String>,
    },
    /// Render `content` (a template over the resolved parameters) and write
    /// it to `path` with the given mode/owner, backing up the original into
    /// the run journal first. No-op when the file already matches.
    /// `validate` accepts one or more validators, applied in order.
    WriteFile {
        path: String,
        content: String,
        mode: String,
        #[serde(default = "default_root")]
        owner: String,
        #[serde(default = "default_root")]
        group: String,
        #[serde(default, deserialize_with = "one_or_many")]
        validate: Vec<Validate>,
        #[serde(default)]
        when: Option<String>,
    },
    /// Run a command. `failure = "warn"` records the failure but the rule
    /// may still succeed (used for inherently noisy commands such as
    /// `freshclam` reporting an up-to-date database).
    Command {
        argv: Vec<String>,
        #[serde(default)]
        failure: FailurePolicy,
        #[serde(default)]
        when: Option<String>,
        /// Note prepended to a `failure = "warn"` warning so the record
        /// states clearly what the failure did not verify (e.g. signature
        /// freshness) without inventing a cause.
        #[serde(default)]
        warning: Option<String>,
        /// Skip this command when the named systemd service is active.
        /// Used to avoid launching a second instance of an updater that is
        /// already running; no service is started or stopped either way.
        #[serde(default)]
        unless_service_active: Option<String>,
        /// Warning recorded when the command is skipped because
        /// `unless_service_active` is active.
        #[serde(default)]
        skipped_warning: Option<String>,
    },
    /// `systemctl enable --now <name>`.
    EnableService {
        name: String,
        #[serde(default)]
        when: Option<String>,
    },
    /// `systemctl restart <name>`.
    RestartService {
        name: String,
        #[serde(default)]
        when: Option<String>,
    },
    /// `systemctl reload <name>`.
    ReloadService {
        name: String,
        #[serde(default)]
        when: Option<String>,
    },
    /// `systemctl disable --now <name>`. With `if_present` the action is a
    /// no-op when the unit does not exist.
    DisableService {
        name: String,
        #[serde(default)]
        if_present: bool,
        #[serde(default)]
        when: Option<String>,
    },
    /// Run one command per element of the list parameter: the argv template
    /// is rendered once per element with `item` bound to it. Shell-free by
    /// design: one clean argv per element instead of a `sh -c` loop.
    CommandEach {
        argv_template: Vec<String>,
        /// Dotted path into the parameter table, e.g. `firewall.allowed_ports`.
        list: String,
        #[serde(default)]
        failure: FailurePolicy,
        #[serde(default)]
        when: Option<String>,
    },
    /// Change a file's permission mode.
    FileMode {
        path: String,
        mode: String,
        #[serde(default)]
        when: Option<String>,
    },
    /// Change a file's owner and group.
    FileOwner {
        path: String,
        owner: String,
        group: String,
        #[serde(default)]
        when: Option<String>,
    },
}

impl Action {
    /// The optional `when` guard shared by all action variants.
    pub fn when(&self) -> Option<&String> {
        match self {
            Action::InstallPackages { when, .. }
            | Action::WriteFile { when, .. }
            | Action::Command { when, .. }
            | Action::CommandEach { when, .. }
            | Action::EnableService { when, .. }
            | Action::RestartService { when, .. }
            | Action::ReloadService { when, .. }
            | Action::DisableService { when, .. }
            | Action::FileMode { when, .. }
            | Action::FileOwner { when, .. } => when.as_ref(),
        }
    }
}

/// How a command action failure affects the rule.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FailurePolicy {
    #[default]
    Fail,
    Warn,
    Ignore,
}

/// Validation performed on a file around installation.
///
/// * `before`: the rendered content is written to a temporary file, the
///   command runs with `{path}` bound to that file, and the target is only
///   replaced when validation succeeds (`visudo -cf`).
/// * `after`: the file is installed, the command runs against the live
///   system, and on failure the journal backup is restored automatically
///   (`sshd -t` on the combined sshd configuration).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Validate {
    pub command: Vec<String>,
    #[serde(default)]
    pub mode: ValidateMode,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ValidateMode {
    #[default]
    Before,
    After,
}

/// Rule-level preflight guard for functions that another implementation
/// may already own (for example an alternative NTP synchroniser). The
/// engine probes `provider_services`; when one is active it never writes
/// configuration or starts this rule's services. If `synchronized_argv`
/// then proves the function is actually provided, the rule is skipped
/// with `skip_message`; otherwise it fails with `conflict_message`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuleGuard {
    /// Service names whose active state indicates an external provider.
    pub provider_services: Vec<String>,
    /// Read-only command whose stdout proves synchronisation.
    pub synchronized_argv: Vec<String>,
    /// Exact trimmed stdout value (case-insensitive) that proves it.
    #[serde(default = "default_synchronized_value")]
    pub synchronized_value: String,
    /// Message when the provider is active and synchronisation is proven.
    pub skip_message: String,
    /// Message when the provider is active but synchronisation is not proven.
    pub conflict_message: String,
}

fn default_synchronized_value() -> String {
    "yes".to_string()
}

/// The audit phase of a rule: read-only checks, all of which must pass.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Audit {
    pub checks: Vec<Check>,
}

/// The apply phase of a rule.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Apply {
    pub actions: Vec<Action>,
}

/// Optional pre-flight safety flow that must succeed before the rule's
/// mutating actions run (enforced on every mutating route, including
/// non-interactive runs; dry-run and audit never trigger it).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Preflight {
    /// Prove that a non-root account with sudo can still log in with a
    /// public key before root and password SSH access are disabled.
    SshAccess,
}

/// A declarative hardening rule.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    /// Schema version of this document.
    #[serde(default = "default_schema")]
    pub schema: u32,
    /// Stable identifier, e.g. `ssh.hardening`.
    pub id: String,
    pub title: String,
    pub description: String,
    pub severity: Severity,
    #[serde(default)]
    pub refs: Refs,
    #[serde(default)]
    pub packages: Packages,
    /// Default parameters; overridden by profile and config parameters.
    #[serde(default)]
    pub params: BTreeMap<String, toml::Value>,
    /// Optional provider guard evaluated before the rule's checks and
    /// actions.
    #[serde(default)]
    pub guard: Option<RuleGuard>,
    pub audit: Audit,
    #[serde(default)]
    pub apply: Option<Apply>,
    /// Re-check after apply; defaults to `audit` when absent.
    #[serde(default)]
    pub verify: Option<Audit>,
    /// Whether applying this rule requires root (default true).
    #[serde(default = "default_true")]
    pub requires_root: bool,
    /// Whether this rule is safe to run inside a container (default true).
    #[serde(default = "default_true")]
    pub safe_in_container: bool,
    /// Whether the remediation can be undone by `adarga rollback`
    /// (default true; file backups are always revertible, package installs
    /// and service state changes are not).
    #[serde(default = "default_true")]
    pub rollback_supported: bool,
    /// Free-text note on what rollback restores.
    #[serde(default)]
    pub rollback: Option<String>,
    /// Free-text platform notes (e.g. supported Ubuntu releases).
    #[serde(default)]
    pub platform: Option<String>,
    /// Pre-flight safety flow required before mutating actions. Reserved
    /// for rules that can lock the operator out of the host.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preflight: Option<Preflight>,
}

fn default_root() -> String {
    "root".to_string()
}

/// Accept a single table or an array of tables for `validate`.
fn one_or_many<'de, D>(deserializer: D) -> Result<Vec<Validate>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    #[derive(serde::Deserialize)]
    #[serde(untagged)]
    enum OneOrMany {
        One(Validate),
        Many(Vec<Validate>),
    }
    Ok(match OneOrMany::deserialize(deserializer)? {
        OneOrMany::One(v) => vec![v],
        OneOrMany::Many(v) => v,
    })
}

fn default_schema() -> u32 {
    RULE_SCHEMA_VERSION
}

fn default_true() -> bool {
    true
}

impl Rule {
    /// Parse and validate one rule document.
    pub fn from_toml_str(source: &str) -> Result<Self, RuleError> {
        let rule: Rule = toml::from_str(source)?;
        rule.validate()?;
        Ok(rule)
    }

    /// Check that the document is well-formed beyond the TOML syntax.
    pub fn validate(&self) -> Result<(), RuleError> {
        if self.schema != RULE_SCHEMA_VERSION {
            return Err(RuleError::new(
                &self.id,
                format!(
                    "unsupported schema version {} (expected {})",
                    self.schema, RULE_SCHEMA_VERSION
                ),
            ));
        }
        if !is_valid_id(&self.id) {
            return Err(RuleError::new(&self.id, "id must match `[a-z][a-z0-9_]*(\\.[a-z][a-z0-9_]*)+` (lowercase, at least one dot)"));
        }
        if self.title.trim().is_empty() {
            return Err(RuleError::new(&self.id, "title must not be empty"));
        }
        if self.description.trim().is_empty() {
            return Err(RuleError::new(&self.id, "description must not be empty"));
        }
        if self.audit.checks.is_empty() {
            return Err(RuleError::new(
                &self.id,
                "audit must have at least one check",
            ));
        }
        for check in &self.audit.checks {
            if let Check::FileMode { mode, .. } = check {
                validate_mode(&self.id, mode)?;
            }
            if let Check::UfwStatus { incoming, outgoing } = check {
                for (direction, value) in [("incoming", incoming), ("outgoing", outgoing)] {
                    if !matches!(value.as_str(), "allow" | "deny" | "reject") {
                        return Err(RuleError::new(
                            &self.id,
                            format!(
                                "ufw_status {direction} must be allow, deny or reject (got `{value}`)"
                            ),
                        ));
                    }
                }
            }
        }
        if let Some(guard) = &self.guard {
            if guard.provider_services.is_empty() {
                return Err(RuleError::new(
                    &self.id,
                    "guard.provider_services must not be empty",
                ));
            }
            if guard.provider_services.iter().any(|s| s.trim().is_empty()) {
                return Err(RuleError::new(
                    &self.id,
                    "guard.provider_services must not contain empty names",
                ));
            }
            if guard.synchronized_argv.is_empty()
                || guard.synchronized_argv.iter().any(|a| a.is_empty())
            {
                return Err(RuleError::new(
                    &self.id,
                    "guard.synchronized_argv must not be empty",
                ));
            }
            if guard.synchronized_value.trim().is_empty() {
                return Err(RuleError::new(
                    &self.id,
                    "guard.synchronized_value must not be empty",
                ));
            }
            if guard.skip_message.trim().is_empty() || guard.conflict_message.trim().is_empty() {
                return Err(RuleError::new(&self.id, "guard messages must not be empty"));
            }
        }
        if let Some(apply) = &self.apply {
            if apply.actions.is_empty() {
                return Err(RuleError::new(
                    &self.id,
                    "apply must have at least one action",
                ));
            }
            for action in &apply.actions {
                self.validate_action(action)?;
            }
        }
        if let Some(verify) = &self.verify {
            if verify.checks.is_empty() {
                return Err(RuleError::new(
                    &self.id,
                    "verify must have at least one check",
                ));
            }
        }
        if let Some(rollback) = &self.rollback {
            if rollback.trim().is_empty() {
                return Err(RuleError::new(&self.id, "rollback note must not be empty"));
            }
        }
        if let Some(preflight) = &self.preflight {
            // The pre-flight flows are hand-written safeguards; keep them
            // bound to the rule they protect so no other rule inherits
            // behaviour it was never audited for.
            match preflight {
                Preflight::SshAccess => {
                    if self.id != "ssh.hardening" {
                        return Err(RuleError::new(
                            &self.id,
                            "preflight `ssh_access` is reserved for rule `ssh.hardening`",
                        ));
                    }
                    if self.apply.is_none() {
                        return Err(RuleError::new(
                            &self.id,
                            "preflight `ssh_access` requires an apply block",
                        ));
                    }
                }
            }
        }
        Ok(())
    }

    fn validate_action(&self, action: &Action) -> Result<(), RuleError> {
        match action {
            Action::WriteFile { mode, validate, .. } => {
                validate_mode(&self.id, mode)?;
                for v in validate {
                    if v.command.is_empty() {
                        return Err(RuleError::new(
                            &self.id,
                            "validate command must not be empty",
                        ));
                    }
                    if !v.command.iter().any(|part| part.contains("{path}"))
                        && v.mode == ValidateMode::Before
                    {
                        return Err(RuleError::new(
                            &self.id,
                            "validate command in `before` mode must reference {path}",
                        ));
                    }
                }
            }
            Action::FileMode { mode, .. } => validate_mode(&self.id, mode)?,
            Action::Command {
                argv,
                warning,
                unless_service_active,
                skipped_warning,
                ..
            } => {
                if argv.is_empty() {
                    return Err(RuleError::new(&self.id, "command argv must not be empty"));
                }
                if warning.as_deref().is_some_and(|w| w.trim().is_empty()) {
                    return Err(RuleError::new(
                        &self.id,
                        "command warning must not be empty",
                    ));
                }
                if unless_service_active
                    .as_deref()
                    .is_some_and(|s| s.trim().is_empty())
                {
                    return Err(RuleError::new(
                        &self.id,
                        "command unless_service_active must not be empty",
                    ));
                }
                if skipped_warning.is_some() && unless_service_active.is_none() {
                    return Err(RuleError::new(
                        &self.id,
                        "command skipped_warning requires unless_service_active",
                    ));
                }
                if skipped_warning
                    .as_deref()
                    .is_some_and(|w| w.trim().is_empty())
                {
                    return Err(RuleError::new(
                        &self.id,
                        "command skipped_warning must not be empty",
                    ));
                }
            }
            Action::InstallPackages { names, .. } if names.is_empty() => {
                return Err(RuleError::new(
                    &self.id,
                    "install_packages names must not be empty",
                ));
            }
            _ => {}
        }
        Ok(())
    }
}

/// Stable rule id format: lowercase segments separated by dots, e.g.
/// `ssh.hardening`.
fn is_valid_id(id: &str) -> bool {
    if id.is_empty() || id.starts_with('.') || id.ends_with('.') || id.contains("..") {
        return false;
    }
    if !id.contains('.') {
        return false;
    }
    for segment in id.split('.') {
        let mut chars = segment.chars();
        match chars.next() {
            Some(c) if c.is_ascii_lowercase() => {}
            _ => return false,
        }
        if !chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_') {
            return false;
        }
    }
    true
}

/// Parse an octal permission mode such as `0600` or `640`.
pub fn parse_mode(mode: &str) -> Result<u32, RuleError> {
    let trimmed = mode.trim();
    if trimmed.is_empty() || trimmed.len() > 4 {
        return Err(RuleError::new("", format!("invalid mode `{mode}`")));
    }
    if !trimmed.chars().all(|c| c.is_ascii_digit() && c < '8') {
        return Err(RuleError::new("", format!("invalid octal mode `{mode}`")));
    }
    u32::from_str_radix(trimmed, 8)
        .map_err(|_| RuleError::new("", format!("invalid mode `{mode}`")))
}

fn validate_mode(id: &str, mode: &str) -> Result<(), RuleError> {
    parse_mode(mode).map(|_| ()).map_err(|e| match e {
        RuleError::Invalid { .. } => RuleError::new(id, format!("invalid mode `{mode}`")),
        other => other,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const FULL_RULE: &str = r#"
schema = 1
id = "ssh.hardening"
title = "Harden the OpenSSH server"
description = "Deploys a hardened drop-in configuration for sshd."
severity = "high"
requires_root = true
safe_in_container = true
rollback_supported = true
rollback = "Restores the previous drop-in from the run journal."
platform = "Ubuntu 22.04 / 24.04"

[refs]
ens = "op.acc.6"
cis = "sshd_disable_root_login"
ccn_stic = ""

[packages]
required = ["openssh-server"]

[params]
banner_path = "/etc/issue.net"
allow_users = []

[[audit.checks]]
type = "file_contains"
path = "/etc/ssh/sshd_config.d/00-hardening.conf"
all = ["PermitRootLogin no", "PasswordAuthentication no"]
any = []

[[audit.checks]]
type = "command"
argv = ["sshd", "-t"]
expect = { type = "exit_zero" }

[[audit.checks]]
type = "file_mode"
path = "/etc/ssh/sshd_config"
mode = "0600"

[[audit.checks]]
type = "service_active"
name = "ssh"

[[apply.actions]]
type = "write_file"
path = "/etc/ssh/sshd_config.d/00-hardening.conf"
content = """
# adarga
PermitRootLogin no
PasswordAuthentication no
"""
mode = "0600"

[[apply.actions]]
type = "command"
argv = ["sshd", "-t"]

[[apply.actions]]
type = "reload_service"
name = "ssh"

[[verify.checks]]
type = "file_contains"
path = "/etc/ssh/sshd_config.d/00-hardening.conf"
all = ["PermitRootLogin no"]
"#;

    #[test]
    fn parses_a_complete_rule() {
        let rule = Rule::from_toml_str(FULL_RULE).unwrap();
        assert_eq!(rule.id, "ssh.hardening");
        assert_eq!(rule.severity, Severity::High);
        assert_eq!(rule.refs.ens, "op.acc.6");
        assert_eq!(rule.refs.cis, "sshd_disable_root_login");
        assert_eq!(rule.refs.ccn_stic, "");
        assert_eq!(rule.packages.required, vec!["openssh-server"]);
        assert!(rule.packages.optional.is_empty());
        assert_eq!(rule.audit.checks.len(), 4);
        assert!(matches!(rule.audit.checks[0], Check::FileContains { .. }));
        assert!(matches!(rule.audit.checks[1], Check::Command { .. }));
        assert!(matches!(rule.audit.checks[2], Check::FileMode { .. }));
        assert!(matches!(rule.audit.checks[3], Check::ServiceActive { .. }));
        let apply = rule.apply.as_ref().unwrap();
        assert_eq!(apply.actions.len(), 3);
        assert!(matches!(apply.actions[0], Action::WriteFile { .. }));
        assert!(matches!(apply.actions[1], Action::Command { .. }));
        assert!(matches!(apply.actions[2], Action::ReloadService { .. }));
        assert!(rule.verify.is_some());
        assert!(rule.requires_root);
        assert!(rule.safe_in_container);
        assert!(rule.rollback_supported);
        // Parameters keep their TOML types.
        assert_eq!(
            rule.params.get("banner_path").and_then(|v| v.as_str()),
            Some("/etc/issue.net")
        );
        assert!(rule.params.get("allow_users").unwrap().is_array());
    }

    #[test]
    fn parses_audit_only_rule_with_defaults() {
        let source = r#"
id = "swap.audit"
title = "Audit swap configuration"
description = "Reports swap entries and whether they look encrypted."
severity = "low"

[[audit.checks]]
type = "swap_report"
"#;
        let rule = Rule::from_toml_str(source).unwrap();
        assert!(rule.apply.is_none());
        assert!(rule.verify.is_none());
        // Defaults: root required, container-safe, rollback supported.
        assert!(rule.requires_root);
        assert!(rule.safe_in_container);
        assert!(rule.rollback_supported);
        assert_eq!(rule.refs, Refs::default());
        assert_eq!(rule.schema, 1); // absent schema defaults to the current version
    }

    #[test]
    fn rejects_wrong_schema_version() {
        let source = FULL_RULE.replace("schema = 1", "schema = 99");
        let err = Rule::from_toml_str(&source).unwrap_err();
        assert!(err.to_string().contains("schema"), "{err}");
    }

    #[test]
    fn rejects_invalid_id() {
        for bad in [
            "SSH",
            "ssh",
            "Ssh.Hardening",
            "ssh..hardening",
            "ssh.hardening!",
        ] {
            let source = FULL_RULE.replace("ssh.hardening", bad);
            assert!(Rule::from_toml_str(&source).is_err(), "id `{bad}` accepted");
        }
    }

    #[test]
    fn rejects_missing_title() {
        let source = FULL_RULE.replace("title = \"Harden the OpenSSH server\"\n", "");
        let err = Rule::from_toml_str(&source).unwrap_err();
        assert!(err.to_string().contains("title"), "{err}");
    }

    #[test]
    fn rejects_invalid_severity() {
        let source = FULL_RULE.replace("severity = \"high\"", "severity = \"critical\"");
        assert!(Rule::from_toml_str(&source).is_err());
    }

    #[test]
    fn rejects_unknown_top_level_key() {
        // An unknown key must be placed before any table header; appending it
        // at the end would make it part of the last table instead.
        let source = format!("unknown_key = 1\n{FULL_RULE}");
        let err = Rule::from_toml_str(&source).unwrap_err();
        assert!(err.to_string().contains("unknown_key"), "{err}");
    }

    #[test]
    fn rejects_empty_audit() {
        let source = r#"
id = "test.empty"
title = "t"
description = "d"
severity = "low"
audit = { checks = [] }
"#;
        let err = Rule::from_toml_str(source).unwrap_err();
        assert!(err.to_string().contains("at least one check"), "{err}");
    }

    #[test]
    fn rejects_bad_mode() {
        for bad in ["0999", "abc", "77777"] {
            let source = FULL_RULE.replace("mode = \"0600\"", &format!("mode = \"{bad}\""));
            assert!(
                Rule::from_toml_str(&source).is_err(),
                "mode `{bad}` accepted"
            );
        }
    }

    #[test]
    fn rejects_before_validate_without_path_placeholder() {
        let source = FULL_RULE.replace(
            r#"
[[apply.actions]]
type = "command"
argv = ["sshd", "-t"]
"#,
            r#"
[[apply.actions]]
type = "write_file"
path = "/etc/sudoers.d/10-hardening"
content = "Defaults env_reset\n"
mode = "0440"
validate = { command = ["visudo", "-c"], mode = "before" }
"#,
        );
        let err = Rule::from_toml_str(&source).unwrap_err();
        assert!(err.to_string().contains("{path}"), "{err}");
    }

    #[test]
    fn accepts_sudoers_style_validation() {
        let source = FULL_RULE.replace(
            r#"
[[apply.actions]]
type = "command"
argv = ["sshd", "-t"]
"#,
            r#"
[[apply.actions]]
type = "write_file"
path = "/etc/sudoers.d/10-hardening"
content = "Defaults env_reset\n"
mode = "0440"
validate = { command = ["visudo", "-cf", "{path}"], mode = "before" }
"#,
        );
        let rule = Rule::from_toml_str(&source).unwrap();
        let actions = &rule.apply.unwrap().actions;
        // The sudoers write_file replaced the command action at index 1.
        match &actions[1] {
            Action::WriteFile { validate, .. } if validate.len() == 1 => {
                assert_eq!(validate[0].command, vec!["visudo", "-cf", "{path}"]);
                assert_eq!(validate[0].mode, ValidateMode::Before);
            }
            other => panic!("unexpected action: {other:?}"),
        }
        assert_eq!(actions.len(), 3);
    }

    #[test]
    fn command_expect_variants() {
        let base = r#"
id = "test.rule"
title = "t"
description = "d"
severity = "low"
[[audit.checks]]
type = "command"
argv = ["ufw", "status"]
"#;
        assert!(matches!(
            Rule::from_toml_str(base).unwrap().audit.checks[0],
            Check::Command {
                expect: CommandExpect::ExitZero,
                ..
            }
        ));
        let contains =
            format!("{base}expect = {{ type = \"output_contains\", patterns = [\"active\"] }}\n");
        assert!(matches!(
            Rule::from_toml_str(&contains).unwrap().audit.checks[0],
            Check::Command {
                expect: CommandExpect::OutputContains { .. },
                ..
            }
        ));
        let lacks = format!("{base}expect = {{ type = \"output_lacks\", pattern = \"x\" }}\n");
        assert!(matches!(
            Rule::from_toml_str(&lacks).unwrap().audit.checks[0],
            Check::Command {
                expect: CommandExpect::OutputLacks { .. },
                ..
            }
        ));
    }

    #[test]
    fn mode_parsing() {
        assert_eq!(parse_mode("0600").unwrap(), 0o600);
        assert_eq!(parse_mode("640").unwrap(), 0o640);
        assert!(parse_mode("8").is_err());
        assert!(parse_mode("").is_err());
    }

    #[test]
    fn failure_policy_defaults_and_values() {
        let source = r#"
id = "pkg.rule"
title = "t"
description = "d"
severity = "medium"
[[audit.checks]]
type = "package_installed"
name = "clamav-daemon"

[[apply.actions]]
type = "command"
argv = ["true"]

[[apply.actions]]
type = "command"
argv = ["freshclam"]
failure = "warn"
"#;
        let rule = Rule::from_toml_str(source).unwrap();
        let actions = &rule.apply.unwrap().actions;
        assert!(matches!(
            actions[0],
            Action::Command {
                failure: FailurePolicy::Fail,
                ..
            }
        ));
        assert!(matches!(
            actions[1],
            Action::Command {
                failure: FailurePolicy::Warn,
                ..
            }
        ));
    }
}
