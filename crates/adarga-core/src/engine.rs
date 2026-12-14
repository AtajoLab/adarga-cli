// SPDX-License-Identifier: Apache-2.0
//! The engine: plan / act / verify state machine over declarative rules.
//!
//! * `audit` evaluates every profile rule's audit checks read-only.
//! * `apply` runs the same audit first (idempotency: compliant rules are
//!   reported as such and left untouched), then executes remediation
//!   actions for the selected rules, journalling every file snapshot and
//!   service state change, and finally re-verifies.
//! * Dry-run never mutates: it renders what *would* happen.

use crate::config::{resolve_params, ResolvedProfile};
use crate::journal::{
    self, CheckEvidence, CommandEvidence, FileBackup, RuleRecord, RuleStatus, RunRecord, ServiceOp,
};
use crate::render::{render, render_when};
use crate::rule::{Action, Check, CommandExpect, FailurePolicy, Rule, ValidateMode};
use crate::system::{CommandOutput, System, SystemError};
use serde::Serialize;

/// Maximum characters of stdout/stderr kept as evidence per command.
const EXCERPT_LIMIT: usize = 2000;

#[derive(Debug, thiserror::Error)]
pub enum EngineError {
    #[error("system: {0}")]
    System(#[from] SystemError),
    #[error("render: {0}")]
    Render(#[from] crate::render::RenderError),
    #[error("journal: {0}")]
    Journal(#[from] crate::journal::JournalError),
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("engine: {0}")]
    Internal(String),
    #[error("unknown rule `{0}`")]
    UnknownRule(String),
    #[error("refusing to apply without root")]
    NotRoot,
    #[error("selection index {0} is out of range")]
    InvalidSelection(usize),
}

/// Phase of rule processing, reported through [ProgressEvent]s so UIs
/// can show live progress while the engine runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Phase {
    /// Read-only compliance checks (the `plan` part of apply).
    Audit,
    /// Remediation actions (or plan rendering in a dry run).
    Act,
    /// Post-apply verification checks.
    Verify,
}

/// Progress event emitted while `audit`/`apply` process rules. `index`
/// is zero-based over the run's selected rules.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub enum ProgressEvent {
    PhaseStart {
        rule_id: String,
        index: usize,
        total: usize,
        phase: Phase,
    },
    RuleDone {
        rule_id: String,
        status: RuleStatus,
    },
}

/// Result of an `audit` pass.
#[derive(Debug, Clone, Serialize)]
pub struct AuditOutcome {
    pub profile: String,
    pub records: Vec<RuleRecord>,
}

impl AuditOutcome {
    pub fn all_passed(&self) -> bool {
        self.records
            .iter()
            .all(|r| matches!(r.status, RuleStatus::Pass | RuleStatus::Skipped))
    }

    pub fn failed(&self) -> Vec<&RuleRecord> {
        self.records
            .iter()
            .filter(|r| matches!(r.status, RuleStatus::Failed | RuleStatus::Error))
            .collect()
    }

    /// The records of rules that are not compliant, in order: the input to
    /// the interactive apply checklist.
    pub fn non_compliant(&self) -> Vec<&RuleRecord> {
        self.records
            .iter()
            .filter(|r| r.status == RuleStatus::Failed)
            .collect()
    }
}

/// Pure selection logic for the interactive apply checklist (S10):
/// map the user's checkbox selection (indices into the non-compliant
/// list) to the rule ids to apply. An empty selection applies nothing.
pub fn selected_rule_ids(
    records: &[RuleRecord],
    selection: &[usize],
) -> Result<Vec<String>, EngineError> {
    let non_compliant: Vec<&RuleRecord> = records
        .iter()
        .filter(|r| r.status == RuleStatus::Failed)
        .collect();
    let mut ids = Vec::new();
    for &index in selection {
        let record = non_compliant
            .get(index)
            .ok_or(EngineError::InvalidSelection(index))?;
        if !ids.contains(&record.id) {
            ids.push(record.id.clone());
        }
    }
    Ok(ids)
}

/// Options for an apply run.
#[derive(Debug, Clone)]
pub struct ApplyOptions {
    pub profile_name: String,
    /// Dry-run: render the plan only, mutate nothing.
    pub dry_run: bool,
    /// Apply only these rule ids; `None` means every profile rule that is
    /// not already compliant.
    pub only: Option<Vec<String>>,
    /// State root (`/var/lib/adarga`).
    pub state_root: String,
}

/// Result of an apply run.
#[derive(Debug, Clone, Serialize)]
pub struct ApplyOutcome {
    pub run_id: Option<String>,
    pub dry_run: bool,
    pub profile: String,
    pub records: Vec<RuleRecord>,
}

impl ApplyOutcome {
    pub fn any_failed(&self) -> bool {
        self.records
            .iter()
            .any(|r| matches!(r.status, RuleStatus::Failed | RuleStatus::Error))
    }
}

/// Which rules of the profile this run touches, with skip reasons applied.
fn select_rules<'a>(
    rules: &'a [Rule],
    profile: &ResolvedProfile,
    only: Option<&[String]>,
) -> Result<Vec<&'a Rule>, EngineError> {
    if let Some(ids) = only {
        let mut selected = Vec::new();
        for id in ids {
            let rule = rules
                .iter()
                .find(|r| r.id == *id)
                .ok_or_else(|| EngineError::UnknownRule(id.clone()))?;
            if profile.skip_rules.contains(id) {
                return Err(EngineError::Internal(format!(
                    "rule `{id}` is excluded by profile `{}`",
                    profile.name
                )));
            }
            selected.push(rule);
        }
        return Ok(selected);
    }
    // Full profile: excluded rules stay in the selection so they are
    // reported as skipped, not silently absent.
    Ok(rules.iter().collect())
}

fn skip_reason(rule: &Rule, system: &dyn System, profile: &ResolvedProfile) -> Option<String> {
    if profile.skip_rules.contains(&rule.id) {
        return Some(format!("excluded by profile `{}`", profile.name));
    }
    if system.is_container() && !rule.safe_in_container {
        return Some("not safe inside a container".to_string());
    }
    if rule.requires_root && !system.is_root() {
        return Some("requires root; re-run as root".to_string());
    }
    None
}

/// Resolve a dotted parameter path to the toml value it points at.
fn lookup_param<'a>(params: &'a toml::Table, dotted: &str) -> Option<&'a toml::Value> {
    let mut current = params;
    let mut segments = dotted.split('.').peekable();
    while let Some(segment) = segments.next() {
        let value = current.get(segment)?;
        if segments.peek().is_none() {
            return Some(value);
        }
        current = value.as_table()?;
    }
    None
}

/// Expand a `command_each` argv template over a list parameter, rendering
/// each argv with `item` bound to the element.
fn expand_command_each(
    argv_template: &[String],
    list_param: &str,
    params: &toml::Table,
) -> Result<Vec<Vec<String>>, EngineError> {
    let list = lookup_param(params, list_param).ok_or_else(|| {
        EngineError::Internal(format!(
            "command_each list `{list_param}` not found in parameters"
        ))
    })?;
    let Some(elements) = list.as_array() else {
        return Err(EngineError::Internal(format!(
            "command_each list `{list_param}` is not an array"
        )));
    };
    let mut invocations = Vec::with_capacity(elements.len());
    for element in elements {
        let mut item_params = params.clone();
        item_params.insert(
            "item".to_string(),
            toml::Value::try_from(element.clone()).map_err(|e| {
                EngineError::Internal(format!("command_each item is not representable: {e}"))
            })?,
        );
        let mut argv = Vec::with_capacity(argv_template.len());
        for part in argv_template {
            argv.push(render(part, &item_params)?);
        }
        invocations.push(argv);
    }
    Ok(invocations)
}

/// Evaluate one check read-only, returning evidence.
fn eval_check(
    system: &dyn System,
    check: &Check,
    params: &toml::Table,
    evidence: &mut Vec<CommandEvidence>,
) -> Result<CheckEvidence, EngineError> {
    match check {
        Check::Command { argv, expect } => {
            let mut rendered = Vec::with_capacity(argv.len());
            for element in argv {
                rendered.push(render(element, params)?);
            }
            let argv_ref: Vec<&str> = rendered.iter().map(|s| s.as_str()).collect();
            let summary = format!("command: {}", rendered.join(" "));
            let output = match system.run_command(&argv_ref) {
                Ok(output) => output,
                Err(SystemError::CommandNotFound(program)) => {
                    return Ok(CheckEvidence {
                        summary,
                        passed: false,
                        detail: format!("`{program}` is not available on this host"),
                    });
                }
                Err(other) => return Err(other.into()),
            };
            record_command(evidence, &rendered, &output);
            let (passed, detail) = match expect {
                CommandExpect::ExitZero => (
                    output.exit_code == 0,
                    format!("exit code {}", output.exit_code),
                ),
                CommandExpect::OutputContains { patterns } => {
                    let mut rendered = Vec::with_capacity(patterns.len());
                    for pattern in patterns {
                        rendered.push(render(pattern, params)?);
                    }
                    let missing: Vec<&str> = rendered
                        .iter()
                        .filter(|p| !output.stdout.contains(p.as_str()))
                        .map(|p| p.as_str())
                        .collect();
                    (
                        output.exit_code == 0 && missing.is_empty(),
                        if missing.is_empty() {
                            format!("exit code {}", output.exit_code)
                        } else {
                            format!("missing in output: {}", missing.join(", "))
                        },
                    )
                }
                CommandExpect::OutputLacks { pattern } => (
                    output.exit_code == 0 && !output.stdout.contains(pattern.as_str()),
                    format!("exit code {}", output.exit_code),
                ),
                CommandExpect::ExitNonZero => (
                    output.exit_code != 0,
                    format!("exit code {}", output.exit_code),
                ),
            };
            Ok(CheckEvidence {
                summary,
                passed,
                detail,
            })
        }
        Check::CommandEach {
            argv_template,
            list,
            expect,
        } => {
            let invocations = expand_command_each(argv_template, list, params)?;
            let summary = format!(
                "command each {list}: {} ({} invocation(s))",
                invocations
                    .first()
                    .map(|argv| argv.join(" "))
                    .unwrap_or_default(),
                invocations.len()
            );
            if invocations.is_empty() {
                return Ok(CheckEvidence {
                    summary,
                    passed: true,
                    detail: "empty list: nothing to check".to_string(),
                });
            }
            let list_value = lookup_param(params, list)
                .cloned()
                .unwrap_or(toml::Value::Integer(0));
            let elements = list_value.as_array().cloned().unwrap_or_default();
            let mut failed = Vec::new();
            for (argv, element) in invocations.iter().zip(elements.iter()) {
                let argv_ref: Vec<&str> = argv.iter().map(|s| s.as_str()).collect();
                let output = match system.run_command(&argv_ref) {
                    Ok(output) => output,
                    Err(SystemError::CommandNotFound(program)) => {
                        return Ok(CheckEvidence {
                            summary,
                            passed: false,
                            detail: format!("`{program}` is not available on this host"),
                        });
                    }
                    Err(other) => return Err(other.into()),
                };
                record_command(evidence, argv, &output);
                // Expect patterns are rendered with the current element
                // bound to `item` so per-element assertions work.
                let mut item_params = params.clone();
                item_params.insert(
                    "item".to_string(),
                    toml::Value::try_from(element.clone())
                        .map_err(|e| EngineError::Internal(e.to_string()))?,
                );
                let pass = match expect {
                    CommandExpect::ExitZero => output.exit_code == 0,
                    CommandExpect::ExitNonZero => output.exit_code != 0,
                    CommandExpect::OutputContains { patterns } => {
                        let rendered: Result<Vec<String>, _> =
                            patterns.iter().map(|p| render(p, &item_params)).collect();
                        let patterns = rendered?;
                        output.exit_code == 0
                            && patterns.iter().all(|p| output.stdout.contains(p.as_str()))
                    }
                    CommandExpect::OutputLacks { pattern } => {
                        let pattern = render(pattern, &item_params)?;
                        output.exit_code == 0 && !output.stdout.contains(&pattern)
                    }
                };
                if !pass {
                    failed.push(format!("{} (exit {})", argv.join(" "), output.exit_code));
                }
            }
            let detail = if failed.is_empty() {
                format!("all {} invocation(s) passed", invocations.len())
            } else {
                format!("failed: {}", failed.join("; "))
            };
            Ok(CheckEvidence {
                summary,
                passed: failed.is_empty(),
                detail,
            })
        }
        Check::FileExists { path } => {
            let path = render(path, params)?;
            let summary = format!("file exists: {path}");
            Ok(CheckEvidence {
                summary,
                passed: system.file_exists(&path),
                detail: if system.file_exists(&path) {
                    "present".to_string()
                } else {
                    "missing".to_string()
                },
            })
        }
        Check::FileContains { path, all, any } => {
            let path = render(path, params)?;
            let mut rendered_all = Vec::with_capacity(all.len());
            for pattern in all {
                rendered_all.push(render(pattern, params)?);
            }
            let mut rendered_any = Vec::with_capacity(any.len());
            for pattern in any {
                rendered_any.push(render(pattern, params)?);
            }
            let summary = format!("file contains: {path}");
            match system.read_file(&path) {
                Ok(content) => {
                    let missing: Vec<&str> = rendered_all
                        .iter()
                        .filter(|needle| !content.contains(needle.as_str()))
                        .map(|s| s.as_str())
                        .collect();
                    let any_ok = rendered_any.is_empty()
                        || rendered_any
                            .iter()
                            .any(|needle| content.contains(needle.as_str()));
                    let passed = missing.is_empty() && any_ok;
                    let mut detail = if missing.is_empty() {
                        "all patterns present".to_string()
                    } else {
                        let shown: Vec<String> = missing
                            .iter()
                            .map(|p| excerpt(p, 120).unwrap_or_default().replace('\n', "\\n"))
                            .collect();
                        format!("missing: {}", shown.join(" | "))
                    };
                    if !any_ok {
                        detail.push_str("; none of the alternative patterns present");
                    }
                    Ok(CheckEvidence {
                        summary,
                        passed,
                        detail,
                    })
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(CheckEvidence {
                    summary,
                    passed: false,
                    detail: "file does not exist".to_string(),
                }),
                Err(e) => Err(e.into()),
            }
        }
        Check::FileMode { path, mode } => {
            let path = render(path, params)?;
            let expected =
                crate::rule::parse_mode(mode).map_err(|e| EngineError::Internal(e.to_string()))?;
            let summary = format!("file mode: {path} == {mode}");
            match system.file_mode(&path) {
                Ok(actual) => Ok(CheckEvidence {
                    summary,
                    passed: actual == expected,
                    detail: format!("actual mode {:o}", actual),
                }),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(CheckEvidence {
                    summary,
                    passed: false,
                    detail: "file does not exist".to_string(),
                }),
                Err(e) => Err(e.into()),
            }
        }
        Check::FileOwner { path, owner, group } => {
            let path = render(path, params)?;
            let summary = format!("file owner: {path} == {owner}");
            let Some(expected_uid) = system.resolve_user(owner) else {
                return Ok(CheckEvidence {
                    summary,
                    passed: false,
                    detail: format!("unknown user `{owner}` on this host"),
                });
            };
            match system.file_owner(&path) {
                Ok(actual) => {
                    let mut passed = actual.uid == expected_uid;
                    let mut detail = format!(
                        "owner {} (uid {})",
                        actual
                            .user_name
                            .unwrap_or_else(|| format!("#{}", actual.uid)),
                        actual.uid
                    );
                    if let Some(group) = group {
                        match system.resolve_group(group) {
                            Some(expected_gid) if actual.gid == expected_gid => {}
                            _ => {
                                passed = false;
                                detail.push_str(&format!(", expected group {group}"));
                            }
                        }
                    }
                    Ok(CheckEvidence {
                        summary,
                        passed,
                        detail,
                    })
                }
                Err(e) if matches!(&e, SystemError::Io(io_e) if io_e.kind() == std::io::ErrorKind::NotFound) => {
                    Ok(CheckEvidence {
                        summary,
                        passed: false,
                        detail: "file does not exist".to_string(),
                    })
                }
                Err(e) => Err(e.into()),
            }
        }
        Check::PackageInstalled { name } => {
            let name = render(name, params)?;
            let summary = format!("package installed: {name}");
            let argv = ["dpkg-query", "-W", "-f=${Status}", &name];
            let output = match system.run_command(&argv) {
                Ok(output) => output,
                Err(SystemError::CommandNotFound(program)) => {
                    return Ok(CheckEvidence {
                        summary,
                        passed: false,
                        detail: format!("`{program}` is not available on this host"),
                    });
                }
                Err(other) => return Err(other.into()),
            };
            record_command(
                evidence,
                &argv.iter().map(|s| s.to_string()).collect::<Vec<_>>(),
                &output,
            );
            let passed = output.exit_code == 0 && output.stdout.contains("install ok installed");
            Ok(CheckEvidence {
                summary,
                passed,
                detail: excerpt(&output.stdout, 200).unwrap_or_default(),
            })
        }
        Check::ServiceActive { name } => {
            let name = render(name, params)?;
            let summary = format!("service active: {name}");
            let output = match system.run_command(&["systemctl", "is-active", "--quiet", &name]) {
                Ok(output) => output,
                Err(SystemError::CommandNotFound(program)) => {
                    return Ok(CheckEvidence {
                        summary,
                        passed: false,
                        detail: format!("`{program}` is not available on this host"),
                    });
                }
                Err(other) => return Err(other.into()),
            };
            record_command(
                evidence,
                &[
                    "systemctl".to_string(),
                    "is-active".to_string(),
                    "--quiet".to_string(),
                    name.clone(),
                ],
                &output,
            );
            Ok(CheckEvidence {
                summary,
                passed: output.exit_code == 0,
                detail: if output.exit_code == 0 {
                    "active".to_string()
                } else {
                    "not active".to_string()
                },
            })
        }
        Check::ServiceEnabled { name } => {
            let name = render(name, params)?;
            let summary = format!("service enabled: {name}");
            let output = match system.run_command(&["systemctl", "is-enabled", "--quiet", &name]) {
                Ok(output) => output,
                Err(SystemError::CommandNotFound(program)) => {
                    return Ok(CheckEvidence {
                        summary,
                        passed: false,
                        detail: format!("`{program}` is not available on this host"),
                    });
                }
                Err(other) => return Err(other.into()),
            };
            record_command(
                evidence,
                &[
                    "systemctl".to_string(),
                    "is-enabled".to_string(),
                    "--quiet".to_string(),
                    name.clone(),
                ],
                &output,
            );
            Ok(CheckEvidence {
                summary,
                passed: output.exit_code == 0,
                detail: if output.exit_code == 0 {
                    "enabled".to_string()
                } else {
                    "not enabled".to_string()
                },
            })
        }
        Check::SwapReport {} => {
            let summary = "swap report".to_string();
            match system.read_file("/proc/swaps") {
                Ok(content) => {
                    let mut details = Vec::new();
                    for line in content.lines().skip(1) {
                        let fields: Vec<&str> = line.split_whitespace().collect();
                        if fields.len() < 2 {
                            continue;
                        }
                        let device = fields[0];
                        let kind = fields[1];
                        let looks_encrypted = device.starts_with("/dev/mapper/")
                            || device.starts_with("/dev/dm-")
                            || device.to_lowercase().contains("crypt")
                            || device.to_lowercase().contains("luks");
                        details.push(format!(
                            "swap on {device} ({kind}, encryption {})",
                            if looks_encrypted {
                                "detected"
                            } else {
                                "not detected"
                            }
                        ));
                    }
                    let detail = if details.is_empty() {
                        "no swap configured".to_string()
                    } else {
                        details.join("; ")
                    };
                    // Informational: always passes, never changes anything.
                    Ok(CheckEvidence {
                        summary,
                        passed: true,
                        detail,
                    })
                }
                Err(_) => Ok(CheckEvidence {
                    summary,
                    passed: true,
                    detail: "swap state could not be read".to_string(),
                }),
            }
        }
    }
}

fn record_command(evidence: &mut Vec<CommandEvidence>, argv: &[String], output: &CommandOutput) {
    evidence.push(CommandEvidence {
        argv: argv.join(" "),
        exit_code: output.exit_code,
        stdout_excerpt: excerpt(&output.stdout, EXCERPT_LIMIT).unwrap_or_default(),
        stderr_excerpt: excerpt(&output.stderr, EXCERPT_LIMIT).unwrap_or_default(),
    });
}

fn excerpt(text: &str, limit: usize) -> Option<String> {
    if text.len() <= limit {
        return Some(text.to_string());
    }
    let mut cut = limit;
    while !text.is_char_boundary(cut) {
        cut -= 1;
    }
    Some(format!("{}…", &text[..cut]))
}

fn run_checks(
    system: &dyn System,
    params: &toml::Table,
    checks: &[Check],
    record: &mut RuleRecord,
) -> Result<Vec<CheckEvidence>, EngineError> {
    let mut results = Vec::new();
    for check in checks {
        results.push(eval_check(system, check, params, &mut record.commands)?);
    }
    Ok(results)
}

/// Run the audit phase for the profile (optionally restricted to `only`
/// rule ids). Read-only: never mutates the host.
/// Invoke a progress callback with panic containment: a panic in the UI
/// layer is logged and swallowed so it can never abort the engine run —
/// most importantly after actions have executed and before the manifest
/// is saved. Unwind safety: the event payload is plain owned data
/// (`String`/`usize`/`RuleStatus`), so `catch_unwind` cannot leave
/// shared state behind; the callback reference itself is `&dyn Fn`, not
/// `&mut`.
fn emit(progress: Option<&dyn Fn(ProgressEvent)>, event: ProgressEvent) {
    let Some(cb) = progress else {
        return;
    };
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| cb(event)));
    if let Err(panic) = result {
        let message = panic
            .downcast_ref::<&str>()
            .map(|s| (*s).to_string())
            .or_else(|| panic.downcast_ref::<String>().cloned())
            .unwrap_or_else(|| "non-string panic payload".to_string());
        tracing::warn!(target: "adarga::engine", "progress callback panicked (event dropped): {message}");
        // The panic must be visible even without a tracing subscriber:
        // a dropped progress event means the UI is de-synced from the run.
        eprintln!("adarga: warning: progress callback panicked; event dropped ({message})");
    }
}

pub fn audit(
    system: &dyn System,
    rules: &[Rule],
    profile: &ResolvedProfile,
    config: &toml::Table,
    only: Option<&[String]>,
) -> Result<AuditOutcome, EngineError> {
    audit_with_progress(system, rules, profile, config, only, None)
}

/// [audit](fn.audit.html) with a progress callback: one `PhaseStart`
/// before each rule's checks and one `RuleDone` when its status is known.
pub fn audit_with_progress(
    system: &dyn System,
    rules: &[Rule],
    profile: &ResolvedProfile,
    config: &toml::Table,
    only: Option<&[String]>,
    progress: Option<&dyn Fn(ProgressEvent)>,
) -> Result<AuditOutcome, EngineError> {
    let selected = select_rules(rules, profile, only)?;
    let total = selected.len();
    let mut records = Vec::new();
    for (index, rule) in selected.into_iter().enumerate() {
        emit(progress, {
            ProgressEvent::PhaseStart {
                rule_id: rule.id.clone(),
                index,
                total,
                phase: Phase::Audit,
            }
        });
        let mut record = RuleRecord::new(rule);
        if let Some(reason) = skip_reason(rule, system, profile) {
            record.status = RuleStatus::Skipped;
            record.message = reason;
            emit(progress, {
                ProgressEvent::RuleDone {
                    rule_id: record.id.clone(),
                    status: record.status,
                }
            });
            records.push(record);
            continue;
        }
        let params = resolve_params(&rule.params, profile.rule_params.get(&rule.id), config);
        // Per-rule containment like apply(): a broken rule must not abort
        // the whole audit.
        match run_checks(system, &params, &rule.audit.checks, &mut record) {
            Ok(checks) => record.checks = checks,
            Err(e) => {
                record.status = RuleStatus::Error;
                record.message = e.to_string();
                emit(progress, {
                    ProgressEvent::RuleDone {
                        rule_id: record.id.clone(),
                        status: record.status,
                    }
                });
                records.push(record);
                continue;
            }
        }
        if record.passed_audit() {
            record.status = RuleStatus::Pass;
            record.message = "compliant".to_string();
        } else {
            record.status = RuleStatus::Failed;
            let first_fail = record
                .checks
                .iter()
                .find(|c| !c.passed)
                .map(|c| format!("{} ({})", c.summary, c.detail))
                .unwrap_or_else(|| "audit failed".to_string());
            record.message = first_fail;
        }
        emit(progress, {
            ProgressEvent::RuleDone {
                rule_id: record.id.clone(),
                status: record.status,
            }
        });
        records.push(record);
    }
    Ok(AuditOutcome {
        profile: profile.name.clone(),
        records,
    })
}

/// Outcome of executing one action.
struct ActionResult {
    ok: bool,
    hard: bool,
    message: String,
}

/// Whether this snapshot is metadata-only (mode/owner changes on an
/// existing file, so the content is untouched and not recorded).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SnapshotKind {
    /// Content will be replaced; record content (unless protected).
    ContentChange,
    /// Only mode/owner change; content is untouched, never recorded.
    MetaOnly,
}

fn file_checksum(content: &str) -> String {
    // SHA-256 via ring would add a dependency; the journal is a local
    // evidence store, so a std hash is documented as advisory only.
    // Use SHA-256 through the `time`-free std path: FxHash is not
    // cryptographic; keep it simple with a hex digest of a repeating
    // polynomial hash and mark it non-cryptographic in the field name.
    use std::collections::hash_map::DefaultHasher;
    use std::hash::{Hash, Hasher};
    let mut hasher = DefaultHasher::new();
    content.hash(&mut hasher);
    format!("{:016x}{:016x}", hasher.finish(), content.len())
}

/// Snapshot a file before it is modified. Content is recorded unless the
/// path is protected (shadow, gshadow, sudoers, private keys) or the
/// snapshot is metadata-only; metadata is always recorded.
fn snapshot_kind_backup(
    system: &dyn System,
    path: &str,
    kind: SnapshotKind,
) -> Result<FileBackup, EngineError> {
    let existed = system.file_exists(path);
    if !existed {
        return Ok(FileBackup {
            path: path.to_string(),
            existed: false,
            content: None,
            checksum: None,
            content_protected: false,
            mode: None,
            owner: None,
            group: None,
        });
    }
    let mode = system.file_mode(path).ok();
    let owner = system.file_owner(path).ok();
    let protected = crate::protected::is_protected_path(path);
    let (content, checksum, content_protected) = if protected {
        (None, None, true)
    } else {
        match kind {
            SnapshotKind::ContentChange => {
                let content = system.read_file(path)?;
                (Some(content.clone()), Some(file_checksum(&content)), false)
            }
            SnapshotKind::MetaOnly => (None, None, false),
        }
    };
    Ok(FileBackup {
        path: path.to_string(),
        existed: true,
        content,
        checksum,
        content_protected,
        mode,
        owner: owner.as_ref().and_then(|o| o.user_name.clone()),
        group: owner.as_ref().and_then(|o| o.group_name.clone()),
    })
}

fn snapshot_file(
    system: &dyn System,
    path: &str,
    kind: SnapshotKind,
    record: &mut RuleRecord,
) -> Result<(), EngineError> {
    let backup = snapshot_kind_backup(system, path, kind)?;
    record.files.push(backup);
    Ok(())
}

fn plan_of(action: &Action, params: &toml::Table) -> Result<String, EngineError> {
    Ok(match action {
        Action::InstallPackages { names, .. } => {
            let mut rendered = Vec::with_capacity(names.len());
            for name in names {
                rendered.push(render(name, params)?);
            }
            format!("install packages: {}", rendered.join(", "))
        }
        Action::WriteFile {
            path,
            content,
            mode,
            owner,
            group,
            ..
        } => {
            let path = render(path, params)?;
            let rendered = render(content, params)?;
            let mut preview: Vec<&str> = rendered.lines().take(6).collect();
            if rendered.lines().count() > 6 {
                preview.push("…");
            }
            format!(
                "write {} (mode {mode}, {owner}:{group}):\n{}",
                path,
                preview.join("\n")
            )
        }
        Action::Command { argv, .. } => {
            let mut rendered = Vec::with_capacity(argv.len());
            for element in argv {
                rendered.push(render(element, params)?);
            }
            format!("run: {}", rendered.join(" "))
        }
        Action::CommandEach {
            argv_template,
            list,
            ..
        } => {
            let invocations = expand_command_each(argv_template, list, params)?;
            let rendered: Vec<String> = invocations.iter().map(|argv| argv.join(" ")).collect();
            format!("run {} command(s): {}", rendered.len(), rendered.join("; "))
        }
        Action::EnableService { name, .. } => format!("enable service: {name}"),
        Action::RestartService { name, .. } => format!("restart service: {name}"),
        Action::ReloadService { name, .. } => format!("reload service: {name}"),
        Action::DisableService { name, .. } => format!("disable service: {name}"),
        Action::FileMode { path, mode, .. } => format!("chmod {mode} on {path}"),
        Action::FileOwner {
            path, owner, group, ..
        } => {
            format!("chown {owner}:{group} on {path}")
        }
    })
}

fn run_action(
    system: &dyn System,
    action: &Action,
    params: &toml::Table,
    record: &mut RuleRecord,
    temp_counter: &mut usize,
    run_dir: &str,
) -> Result<ActionResult, EngineError> {
    // Conditional actions: evaluate the guard first.
    if let Some(when) = action_when(action) {
        if !render_when(when, params)? {
            return Ok(ActionResult {
                ok: true,
                hard: false,
                message: "skipped (guard false)".to_string(),
            });
        }
    }
    match action {
        Action::InstallPackages {
            names, optional, ..
        } => {
            let mut rendered = Vec::with_capacity(names.len());
            for name in names {
                rendered.push(render(name, params)?);
            }
            let mut argv = vec![
                "apt-get".to_string(),
                "install".to_string(),
                "-y".to_string(),
            ];
            argv.extend(rendered.iter().cloned());
            let argv_ref: Vec<&str> = argv.iter().map(|s| s.as_str()).collect();
            let output = match system.run_command(&argv_ref) {
                Ok(output) => output,
                Err(SystemError::CommandNotFound(program)) => {
                    let message = format!("`{program}` is not available on this host");
                    if *optional {
                        record.warnings.push(message.clone());
                        return Ok(ActionResult {
                            ok: true,
                            hard: false,
                            message,
                        });
                    }
                    return Ok(ActionResult {
                        ok: false,
                        hard: true,
                        message,
                    });
                }
                Err(other) => return Err(other.into()),
            };
            record_command(&mut record.commands, &argv, &output);
            if output.exit_code == 0 {
                Ok(ActionResult {
                    ok: true,
                    hard: false,
                    message: "packages installed".to_string(),
                })
            } else {
                let message = format!(
                    "apt-get install failed (exit {}): {}",
                    output.exit_code,
                    excerpt(&output.stderr, 300).unwrap_or_default()
                );
                if *optional {
                    record.warnings.push(message.clone());
                    return Ok(ActionResult {
                        ok: true,
                        hard: false,
                        message,
                    });
                }
                Ok(ActionResult {
                    ok: false,
                    hard: true,
                    message,
                })
            }
        }
        Action::WriteFile {
            path,
            content,
            mode,
            owner,
            group,
            validate,
            ..
        } => {
            let path = render(path, params)?;
            let rendered = render(content, params)?;
            let mode =
                crate::rule::parse_mode(mode).map_err(|e| EngineError::Internal(e.to_string()))?;
            let owner = render(owner, params)?;
            let group = render(group, params)?;

            // Idempotent no-op when everything already matches.
            if system.file_exists(&path) {
                let content_matches = system
                    .read_file(&path)
                    .map(|c| c == rendered)
                    .unwrap_or(false);
                let mode_matches = system.file_mode(&path).map(|m| m == mode).unwrap_or(false);
                let owner_matches = system
                    .file_owner(&path)
                    .map(|o| {
                        o.user_name.as_deref() == Some(owner.as_str())
                            && o.group_name.as_deref() == Some(group.as_str())
                    })
                    .unwrap_or(false);
                if content_matches && mode_matches && owner_matches {
                    return Ok(ActionResult {
                        ok: true,
                        hard: false,
                        message: "file already up to date".to_string(),
                    });
                }
            }

            snapshot_file(system, &path, SnapshotKind::ContentChange, record)?;

            // Validators run in order: `before` validators check the
            // candidate against a temporary file (never installed on
            // failure); `after` validators check the effective live
            // configuration and restore the journal backup on failure.
            let mut installed_validated = false;
            for validate in validate {
                match validate.mode {
                    ValidateMode::Before => {
                        // Write the candidate to a temporary file, validate
                        // it there, and only then install it.
                        system.create_dir_all(&format!("{run_dir}/validate"))?;
                        *temp_counter += 1;
                        let temp_path = format!("{run_dir}/validate/{temp_counter}.tmp");
                        system.write_file(&temp_path, &rendered)?;
                        let argv: Vec<String> = validate
                            .command
                            .iter()
                            .map(|part| part.replace("{path}", &temp_path))
                            .collect();
                        let argv_ref: Vec<&str> = argv.iter().map(|s| s.as_str()).collect();
                        let output = match system.run_command(&argv_ref) {
                            Ok(output) => output,
                            Err(SystemError::CommandNotFound(program)) => {
                                let _ = system.remove_file(&temp_path);
                                return Ok(ActionResult {
                                    ok: false,
                                    hard: true,
                                    message: format!(
                                        "validator `{program}` is not available; refusing to install"
                                    ),
                                });
                            }
                            Err(other) => return Err(other.into()),
                        };
                        record_command(&mut record.commands, &argv, &output);
                        let _ = system.remove_file(&temp_path);
                        if output.exit_code != 0 {
                            return Ok(ActionResult {
                                ok: false,
                                hard: true,
                                message: format!(
                                    "validation failed (exit {}): {}",
                                    output.exit_code,
                                    excerpt(&output.stderr, 300).unwrap_or_default()
                                ),
                            });
                        }
                    }
                    ValidateMode::After => {
                        // Install first, validate the live configuration,
                        // restore the journal backup on failure.
                        write_with_meta(system, &path, &rendered, mode, &owner, &group)?;
                        installed_validated = true;
                        let argv_ref: Vec<&str> =
                            validate.command.iter().map(|s| s.as_str()).collect();
                        let output = match system.run_command(&argv_ref) {
                            Ok(output) => output,
                            Err(SystemError::CommandNotFound(program)) => {
                                restore_last_backup(system, record)?;
                                return Ok(ActionResult {
                                    ok: false,
                                    hard: true,
                                    message: format!(
                                        "validator `{program}` is not available; restored previous file"
                                    ),
                                });
                            }
                            Err(other) => return Err(other.into()),
                        };
                        record_command(
                            &mut record.commands,
                            &validate
                                .command
                                .iter()
                                .map(|s| s.to_string())
                                .collect::<Vec<_>>(),
                            &output,
                        );
                        if output.exit_code != 0 {
                            restore_last_backup(system, record)?;
                            return Ok(ActionResult {
                                ok: false,
                                hard: true,
                                message: format!(
                                    "validation failed (exit {}): {} — restored previous file",
                                    output.exit_code,
                                    excerpt(&output.stderr, 300).unwrap_or_default()
                                ),
                            });
                        }
                    }
                }
            }
            if installed_validated {
                // After-validators already wrote the file.
                return Ok(ActionResult {
                    ok: true,
                    hard: false,
                    message: "file written (validated)".to_string(),
                });
            }

            write_with_meta(system, &path, &rendered, mode, &owner, &group)?;
            Ok(ActionResult {
                ok: true,
                hard: false,
                message: "file written".to_string(),
            })
        }
        Action::Command { argv, failure, .. } => {
            let mut rendered = Vec::with_capacity(argv.len());
            for element in argv {
                rendered.push(render(element, params)?);
            }
            let argv_ref: Vec<&str> = rendered.iter().map(|s| s.as_str()).collect();
            let output = match system.run_command(&argv_ref) {
                Ok(output) => output,
                Err(SystemError::CommandNotFound(program)) => {
                    let message = format!("`{program}` is not available on this host");
                    if *failure == FailurePolicy::Ignore || *failure == FailurePolicy::Warn {
                        record.warnings.push(message.clone());
                        return Ok(ActionResult {
                            ok: true,
                            hard: false,
                            message,
                        });
                    }
                    return Ok(ActionResult {
                        ok: false,
                        hard: true,
                        message,
                    });
                }
                Err(other) => return Err(other.into()),
            };
            record_command(&mut record.commands, &rendered, &output);
            if output.exit_code == 0 {
                Ok(ActionResult {
                    ok: true,
                    hard: false,
                    message: "ok".to_string(),
                })
            } else {
                let message = format!(
                    "exit code {}: {}",
                    output.exit_code,
                    excerpt(&output.stderr, 300).unwrap_or_default()
                );
                match failure {
                    FailurePolicy::Fail => Ok(ActionResult {
                        ok: false,
                        hard: true,
                        message,
                    }),
                    FailurePolicy::Warn => {
                        record.warnings.push(message.clone());
                        Ok(ActionResult {
                            ok: true,
                            hard: false,
                            message,
                        })
                    }
                    FailurePolicy::Ignore => Ok(ActionResult {
                        ok: true,
                        hard: false,
                        message,
                    }),
                }
            }
        }
        Action::CommandEach {
            argv_template,
            list,
            failure,
            ..
        } => {
            let invocations = expand_command_each(argv_template, list, params)?;
            let mut failed = Vec::new();
            let mut unavailable: Option<String> = None;
            let mut ran = 0usize;
            for argv in &invocations {
                let argv_ref: Vec<&str> = argv.iter().map(|s| s.as_str()).collect();
                let output = match system.run_command(&argv_ref) {
                    Ok(output) => output,
                    Err(SystemError::CommandNotFound(program)) => {
                        unavailable = Some(program);
                        break;
                    }
                    Err(other) => return Err(other.into()),
                };
                record_command(&mut record.commands, argv, &output);
                ran += 1;
                if output.exit_code != 0 {
                    failed.push(format!(
                        "{} (exit {}): {}",
                        argv.join(" "),
                        output.exit_code,
                        excerpt(&output.stderr, 300).unwrap_or_default()
                    ));
                }
            }
            if let Some(program) = unavailable {
                let message = format!("`{program}` is not available on this host");
                if *failure == FailurePolicy::Ignore || *failure == FailurePolicy::Warn {
                    record.warnings.push(message.clone());
                    return Ok(ActionResult {
                        ok: true,
                        hard: false,
                        message,
                    });
                }
                return Ok(ActionResult {
                    ok: false,
                    hard: true,
                    message,
                });
            }
            if failed.is_empty() {
                Ok(ActionResult {
                    ok: true,
                    hard: false,
                    message: format!("{ran} command(s) ok"),
                })
            } else {
                let message = failed.join("; ");
                match failure {
                    FailurePolicy::Fail => Ok(ActionResult {
                        ok: false,
                        hard: true,
                        message,
                    }),
                    FailurePolicy::Warn => {
                        record.warnings.push(message.clone());
                        Ok(ActionResult {
                            ok: true,
                            hard: false,
                            message,
                        })
                    }
                    FailurePolicy::Ignore => Ok(ActionResult {
                        ok: true,
                        hard: false,
                        message,
                    }),
                }
            }
        }
        Action::EnableService { name, .. } => {
            let was_enabled = service_is_enabled(system, name);
            let argv = ["systemctl", "enable", "--now", name];
            let output = run_systemctl(system, &argv, record)?;
            record.services.push(ServiceOp {
                name: name.clone(),
                op: "enable".to_string(),
                was_enabled,
            });
            Ok(ActionResult {
                ok: output.exit_code == 0,
                hard: true,
                message: if output.exit_code == 0 {
                    "enabled".to_string()
                } else {
                    format!("systemctl failed (exit {})", output.exit_code)
                },
            })
        }
        Action::RestartService { name, .. } => {
            let argv = ["systemctl", "restart", name];
            let output = run_systemctl(system, &argv, record)?;
            record.services.push(ServiceOp {
                name: name.clone(),
                op: "restart".to_string(),
                was_enabled: None,
            });
            Ok(ActionResult {
                ok: output.exit_code == 0,
                hard: true,
                message: if output.exit_code == 0 {
                    "restarted".to_string()
                } else {
                    format!("systemctl failed (exit {})", output.exit_code)
                },
            })
        }
        Action::ReloadService { name, .. } => {
            let argv = ["systemctl", "reload", name];
            let output = run_systemctl(system, &argv, record)?;
            record.services.push(ServiceOp {
                name: name.clone(),
                op: "reload".to_string(),
                was_enabled: None,
            });
            Ok(ActionResult {
                ok: output.exit_code == 0,
                hard: true,
                message: if output.exit_code == 0 {
                    "reloaded".to_string()
                } else {
                    format!("systemctl failed (exit {})", output.exit_code)
                },
            })
        }
        Action::DisableService {
            name, if_present, ..
        } => {
            if *if_present && !service_unit_exists(system, name) {
                return Ok(ActionResult {
                    ok: true,
                    hard: false,
                    message: format!("unit `{name}` not present; nothing to do"),
                });
            }
            let was_enabled = service_is_enabled(system, name);
            let argv = ["systemctl", "disable", "--now", name];
            let output = run_systemctl(system, &argv, record)?;
            record.services.push(ServiceOp {
                name: name.clone(),
                op: "disable".to_string(),
                was_enabled,
            });
            Ok(ActionResult {
                ok: output.exit_code == 0,
                hard: true,
                message: if output.exit_code == 0 {
                    "disabled".to_string()
                } else {
                    format!("systemctl failed (exit {})", output.exit_code)
                },
            })
        }
        Action::FileMode { path, mode, .. } => {
            let path = render(path, params)?;
            let mode =
                crate::rule::parse_mode(mode).map_err(|e| EngineError::Internal(e.to_string()))?;
            snapshot_file(system, &path, SnapshotKind::MetaOnly, record)?;
            system.set_file_mode(&path, mode)?;
            Ok(ActionResult {
                ok: true,
                hard: false,
                message: format!("mode set to {:o}", mode),
            })
        }
        Action::FileOwner {
            path, owner, group, ..
        } => {
            let path = render(path, params)?;
            snapshot_file(system, &path, SnapshotKind::MetaOnly, record)?;
            system.set_file_owner(&path, owner, group)?;
            Ok(ActionResult {
                ok: true,
                hard: false,
                message: format!("owner set to {owner}:{group}"),
            })
        }
    }
}

fn action_when(action: &Action) -> Option<&String> {
    action.when()
}

fn run_systemctl(
    system: &dyn System,
    argv: &[&str],
    record: &mut RuleRecord,
) -> Result<CommandOutput, EngineError> {
    let output = match system.run_command(argv) {
        Ok(output) => output,
        Err(SystemError::CommandNotFound(program)) => {
            return Err(EngineError::Internal(format!(
                "`{program}` is not available; this rule needs systemd"
            )))
        }
        Err(other) => return Err(other.into()),
    };
    record_command(
        &mut record.commands,
        &argv.iter().map(|s| s.to_string()).collect::<Vec<_>>(),
        &output,
    );
    Ok(output)
}

fn service_is_enabled(system: &dyn System, name: &str) -> Option<bool> {
    match system.run_command(&["systemctl", "is-enabled", "--quiet", name]) {
        Ok(output) => Some(output.exit_code == 0),
        Err(_) => None,
    }
}

fn service_unit_exists(system: &dyn System, name: &str) -> bool {
    system
        .run_command(&["systemctl", "cat", name])
        .map(|o| o.exit_code == 0)
        .unwrap_or(false)
}

fn write_with_meta(
    system: &dyn System,
    path: &str,
    content: &str,
    mode: u32,
    owner: &str,
    group: &str,
) -> Result<(), EngineError> {
    // One atomic step: temp file in the same directory, mode and owner
    // applied to the open handle, rename over the target. The target is
    // never visible partially written or with umask permissions.
    system.write_file_meta(path, content, Some(mode), Some((owner, group)))?;
    Ok(())
}

fn restore_last_backup(system: &dyn System, record: &RuleRecord) -> Result<(), EngineError> {
    let Some(backup) = record.files.last() else {
        return Ok(());
    };
    if backup.existed {
        // Atomic restore: mode and owner from the snapshot are re-applied
        // on the descriptor before the rename, so the restored file is
        // never briefly visible with umask permissions or truncated.
        let content = backup.content.clone().unwrap_or_default();
        system.write_file_meta(
            &backup.path,
            &content,
            backup.mode,
            backup.owner.as_deref().zip(backup.group.as_deref()),
        )?;
    } else {
        let _ = system.remove_file(&backup.path);
    }
    Ok(())
}

/// Apply remediations for the selected rules of a profile.
///
/// The run journal (with file backups for rollback) is written under
/// `<state_root>/runs/<run_id>/` unless this is a dry run.
pub fn apply(
    system: &dyn System,
    rules: &[Rule],
    profile: &ResolvedProfile,
    config: &toml::Table,
    options: &ApplyOptions,
) -> Result<ApplyOutcome, EngineError> {
    apply_with_progress(system, rules, profile, config, options, None)
}

/// [apply](fn.apply.html) with a progress callback: `PhaseStart` for each
/// rule's audit / act / verify phases and `RuleDone` when its final status
/// is known.
pub fn apply_with_progress(
    system: &dyn System,
    rules: &[Rule],
    profile: &ResolvedProfile,
    config: &toml::Table,
    options: &ApplyOptions,
    progress: Option<&dyn Fn(ProgressEvent)>,
) -> Result<ApplyOutcome, EngineError> {
    let selected = select_rules(rules, profile, options.only.as_deref())?;
    let total = selected.len();

    if !options.dry_run {
        let needs_root = selected.iter().any(|r| r.requires_root);
        if needs_root && !system.is_root() {
            return Err(EngineError::NotRoot);
        }
    }

    let run_id = if options.dry_run {
        None
    } else {
        Some(journal::new_run_id())
    };
    let state_root = options.state_root.trim_end_matches('/').to_string();
    let run_dir = run_id
        .as_ref()
        .map(|id| journal::run_dir(&state_root, id))
        .unwrap_or_default();

    // Concurrency: one mutating run at a time.
    let _lock = if options.dry_run {
        None
    } else {
        Some(system.lock_exclusive(&format!("{state_root}/adarga.lock"))?)
    };

    let started_at = timestamp();
    let mut records: Vec<RuleRecord> = Vec::new();
    let mut temp_counter = 0usize;

    for (index, rule) in selected.into_iter().enumerate() {
        emit(progress, {
            ProgressEvent::PhaseStart {
                rule_id: rule.id.clone(),
                index,
                total,
                phase: Phase::Audit,
            }
        });
        let mut record = RuleRecord::new(rule);
        if let Some(reason) = skip_reason(rule, system, profile) {
            record.status = RuleStatus::Skipped;
            record.message = reason;
            emit(progress, {
                ProgressEvent::RuleDone {
                    rule_id: record.id.clone(),
                    status: record.status,
                }
            });
            records.push(record);
            continue;
        }
        let params = resolve_params(&rule.params, profile.rule_params.get(&rule.id), config);

        // Phase 1 — plan: audit first. Compliant rules are left alone,
        // which is what makes `apply` idempotent. Per-rule errors are
        // contained: a failing rule must never abort the run after other
        // rules have already been modified (the journal has to survive).
        match run_checks(system, &params, &rule.audit.checks, &mut record) {
            Ok(checks) => record.checks = checks,
            Err(e) => {
                record.status = RuleStatus::Error;
                record.message = e.to_string();
                emit(progress, {
                    ProgressEvent::RuleDone {
                        rule_id: record.id.clone(),
                        status: record.status,
                    }
                });
                records.push(record);
                continue;
            }
        }
        if record.passed_audit() {
            record.status = RuleStatus::Pass;
            record.message = "already compliant".to_string();
            emit(progress, {
                ProgressEvent::RuleDone {
                    rule_id: record.id.clone(),
                    status: record.status,
                }
            });
            records.push(record);
            continue;
        }

        let Some(apply) = rule.apply.as_ref() else {
            record.status = RuleStatus::Failed;
            record.message =
                "not compliant and the rule has no remediation (audit-only rule)".to_string();
            emit(progress, {
                ProgressEvent::RuleDone {
                    rule_id: record.id.clone(),
                    status: record.status,
                }
            });
            records.push(record);
            continue;
        };

        // Phase 2 — act (or just report the plan in a dry run).
        if options.dry_run {
            emit(progress, {
                ProgressEvent::PhaseStart {
                    rule_id: rule.id.clone(),
                    index,
                    total,
                    phase: Phase::Act,
                }
            });
            let mut planned = Vec::new();
            let mut plan_failed = false;
            for action in &apply.actions {
                match plan_of(action, &params) {
                    Ok(step) => planned.push(step),
                    Err(e) => {
                        planned.push(format!("could not render plan: {e}"));
                        plan_failed = true;
                        break;
                    }
                }
            }
            record.status = if plan_failed {
                RuleStatus::Error
            } else {
                RuleStatus::Planned
            };
            record.message = planned.join("; ");
            emit(progress, {
                ProgressEvent::RuleDone {
                    rule_id: record.id.clone(),
                    status: record.status,
                }
            });
            records.push(record);
            continue;
        }

        emit(progress, {
            ProgressEvent::PhaseStart {
                rule_id: rule.id.clone(),
                index,
                total,
                phase: Phase::Act,
            }
        });
        let mut action_failed = None;
        let mut engine_error: Option<String> = None;
        for action in &apply.actions {
            match run_action(
                system,
                action,
                &params,
                &mut record,
                &mut temp_counter,
                &run_dir,
            ) {
                Ok(result) if result.ok => {}
                Ok(result) => {
                    action_failed = Some(result.message);
                    if result.hard {
                        break;
                    }
                }
                Err(e) => {
                    engine_error = Some(e.to_string());
                    break;
                }
            }
        }

        // Phase 3 — verify: re-check the rule's own verification checks
        // (or its audit when no explicit verify block exists).
        emit(progress, {
            ProgressEvent::PhaseStart {
                rule_id: rule.id.clone(),
                index,
                total,
                phase: Phase::Verify,
            }
        });
        let verify_checks = rule
            .verify
            .as_ref()
            .map(|v| v.checks.as_slice())
            .unwrap_or(rule.audit.checks.as_slice());
        match run_checks(system, &params, verify_checks, &mut record) {
            Ok(checks) => record.post_checks = checks,
            Err(e) => {
                engine_error.get_or_insert(e.to_string());
            }
        }

        if let Some(error) = engine_error {
            record.status = RuleStatus::Error;
            record.message = error;
        } else if let Some(failure) = action_failed {
            record.status = RuleStatus::Failed;
            record.message = failure;
        } else if record.post_checks.iter().all(|c| c.passed) {
            record.status = RuleStatus::Fixed;
            record.message = "remediated and verified".to_string();
        } else {
            record.status = RuleStatus::Failed;
            let first_fail = record
                .post_checks
                .iter()
                .find(|c| !c.passed)
                .map(|c| format!("{} ({})", c.summary, c.detail))
                .unwrap_or_else(|| "verification failed".to_string());
            record.message = format!("verification failed: {first_fail}");
        }
        emit(progress, {
            ProgressEvent::RuleDone {
                rule_id: record.id.clone(),
                status: record.status,
            }
        });
        records.push(record);
    }

    let finished_at = timestamp();
    if let Some(run_id) = run_id.as_ref() {
        let run_record = RunRecord {
            run_id: run_id.clone(),
            started_at,
            finished_at,
            profile: options.profile_name.clone(),
            dry_run: options.dry_run,
            rolled_back: false,
            rules: records.clone(),
        };
        journal::save_manifest(system, &run_dir, &run_record)?;
        journal::register_run(system, &state_root, run_id)?;
    }

    Ok(ApplyOutcome {
        run_id,
        dry_run: options.dry_run,
        profile: options.profile_name.clone(),
        records,
    })
}

fn timestamp() -> String {
    use time::format_description::well_known::Rfc3339;
    use time::OffsetDateTime;
    OffsetDateTime::now_utc()
        .format(&Rfc3339)
        .unwrap_or_else(|_| "unknown".to_string())
}

#[cfg(test)]
mod tests;
