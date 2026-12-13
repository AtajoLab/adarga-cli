// SPDX-License-Identifier: Apache-2.0
//! Run journal: every mutating run records, per rule, the file snapshots
//! taken before modification, the service state changes, and the command
//! evidence. `adarga rollback` replays a journal in reverse.

use serde::{Deserialize, Serialize};

use crate::system::System;

/// Journal file name inside a run directory.
pub const MANIFEST_FILE: &str = "manifest.json";

#[derive(Debug, thiserror::Error)]
pub enum JournalError {
    #[error("journal io: {0}")]
    Io(#[from] std::io::Error),
    #[error("journal system: {0}")]
    System(#[from] crate::system::SystemError),
    #[error("journal `{path}` is invalid: {message}")]
    Invalid { path: String, message: String },
}

/// Outcome of rolling back one rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RollbackOutcome {
    /// All recorded changes were restored.
    Reverted,
    /// Files were restored but parts of the remediation (packages, service
    /// state) are not undoable; the rule declared `rollback_supported = false`.
    PartiallyReverted,
    /// The rule recorded nothing revertible.
    NothingToDo,
}

/// Result status of a rule in a run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleStatus {
    /// Audit passed (or the rule was already compliant at apply time).
    Pass,
    /// Audit failed, remediation ran, verify passed.
    Fixed,
    /// Remediation ran but verify still fails.
    Failed,
    /// Rule not selected or not applicable; see `message`.
    Skipped,
    /// Internal error while processing the rule.
    Error,
    /// Dry-run: the rule is not compliant and these actions were planned.
    Planned,
}

/// Evidence of one audit or verify check.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CheckEvidence {
    pub summary: String,
    pub passed: bool,
    pub detail: String,
}

/// Evidence of one executed command.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CommandEvidence {
    pub argv: String,
    pub exit_code: i32,
    pub stdout_excerpt: String,
    pub stderr_excerpt: String,
}

/// Snapshot of a file before it was modified by the run.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileBackup {
    pub path: String,
    pub existed: bool,
    /// Original content when the file existed (config files are text).
    pub content: Option<String>,
    /// Original mode/owner when the file existed.
    pub mode: Option<u32>,
    pub owner: Option<String>,
    pub group: Option<String>,
}

/// A service state change performed by the run.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceOp {
    pub name: String,
    /// `enable` | `disable` | `restart` | `reload`.
    pub op: String,
    /// Prior `systemctl is-enabled` state for enable/disable operations.
    pub was_enabled: Option<bool>,
}

/// Everything the journal records about one rule in one run.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuleRecord {
    pub id: String,
    pub title: String,
    pub severity: String,
    #[serde(default)]
    pub refs: crate::rule::Refs,
    pub status: RuleStatus,
    pub message: String,
    #[serde(default)]
    pub checks: Vec<CheckEvidence>,
    #[serde(default)]
    pub post_checks: Vec<CheckEvidence>,
    #[serde(default)]
    pub files: Vec<FileBackup>,
    #[serde(default)]
    pub services: Vec<ServiceOp>,
    #[serde(default)]
    pub commands: Vec<CommandEvidence>,
    #[serde(default)]
    pub warnings: Vec<String>,
    /// The rule declared its remediation undoable or not.
    #[serde(default = "default_true")]
    pub rollback_supported: bool,
}

fn default_true() -> bool {
    true
}

impl RuleRecord {
    /// A fresh record for a rule, used by the engine while it works.
    pub fn new(rule: &crate::rule::Rule) -> Self {
        Self {
            id: rule.id.clone(),
            title: rule.title.clone(),
            severity: rule.severity.as_str().to_string(),
            refs: rule.refs.clone(),
            status: RuleStatus::Error,
            message: String::new(),
            checks: Vec::new(),
            post_checks: Vec::new(),
            files: Vec::new(),
            services: Vec::new(),
            commands: Vec::new(),
            warnings: Vec::new(),
            rollback_supported: rule.rollback_supported,
        }
    }

    pub fn passed_audit(&self) -> bool {
        self.checks.iter().all(|c| c.passed)
    }
}

/// One run of `adarga apply` (or rollback evidence for a prior one).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RunRecord {
    pub run_id: String,
    /// RFC 3339 UTC timestamp.
    pub started_at: String,
    pub finished_at: String,
    pub profile: String,
    pub dry_run: bool,
    pub rules: Vec<RuleRecord>,
}

impl RunRecord {
    pub fn applied_rule_ids(&self) -> Vec<&str> {
        self.rules
            .iter()
            .filter(|r| matches!(r.status, RuleStatus::Fixed | RuleStatus::Failed))
            .map(|r| r.id.as_str())
            .collect()
    }
}

/// Generate a run id: UTC timestamp, process id and a monotonic
/// counter, e.g. `20260214T101500Z-p1234-1`. Unique within a process even
/// when several runs start in the same second.
pub fn new_run_id() -> String {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use time::format_description::well_known::Rfc3339;
    use time::OffsetDateTime;
    static COUNTER: AtomicUsize = AtomicUsize::new(1);
    let now = OffsetDateTime::now_utc()
        .format(&Rfc3339)
        .unwrap_or_else(|_| "unknown".to_string());
    // 2026-02-14T10:15:00.123456789Z -> 20260214T101500Z
    let compact: String = now
        .chars()
        .filter(|c| c.is_ascii_digit())
        .take(14)
        .collect();
    let sequence = COUNTER.fetch_add(1, Ordering::Relaxed);
    format!("{compact}Z-p{}-{sequence}", std::process::id())
}

/// Directory of one run under the state root.
pub fn run_dir(state_root: &str, run_id: &str) -> String {
    format!("{state_root}/runs/{run_id}")
}

/// Persist a run record as `<run dir>/manifest.json`.
pub fn save_manifest(
    system: &dyn System,
    dir: &str,
    record: &RunRecord,
) -> Result<(), JournalError> {
    system.create_dir_all(dir)?;
    let json = serde_json::to_string_pretty(record).map_err(|e| JournalError::Invalid {
        path: dir.to_string(),
        message: e.to_string(),
    })?;
    system.write_file(&format!("{dir}/{MANIFEST_FILE}"), &json)?;
    Ok(())
}

/// Load a run record previously written by [`save_manifest`].
pub fn load_manifest(system: &dyn System, dir: &str) -> Result<RunRecord, JournalError> {
    let path = format!("{dir}/{MANIFEST_FILE}");
    let content = system.read_file(&path).map_err(|e| JournalError::Invalid {
        path: dir.to_string(),
        message: format!("cannot read {path}: {e}"),
    })?;
    serde_json::from_str(&content).map_err(|e| JournalError::Invalid {
        path: dir.to_string(),
        message: e.to_string(),
    })
}

/// List run ids under the state root, sorted ascending (oldest first).
pub fn list_runs(system: &dyn System, state_root: &str) -> Vec<String> {
    let index_path = format!("{state_root}/runs/index");
    match system.read_file(&index_path) {
        Ok(content) => content
            .lines()
            .map(|l| l.trim().to_string())
            .filter(|l| !l.is_empty())
            .collect(),
        Err(_) => Vec::new(),
    }
}

/// Append a run id to the run index so runs can be discovered without
/// directory listing support on all System implementations.
pub fn register_run(
    system: &dyn System,
    state_root: &str,
    run_id: &str,
) -> Result<(), JournalError> {
    let mut runs = list_runs(system, state_root);
    if !runs.iter().any(|r| r == run_id) {
        runs.push(run_id.to_string());
    }
    let mut content = runs.join("\n");
    content.push('\n');
    system.create_dir_all(&format!("{state_root}/runs"))?;
    system.write_file(&format!("{state_root}/runs/index"), &content)?;
    Ok(())
}

/// Resolve the newest registered run directory, or `None` when there are
/// no runs.
pub fn latest_run_dir(system: &dyn System, state_root: &str) -> Option<String> {
    list_runs(system, state_root)
        .last()
        .map(|run_id| run_dir(state_root, run_id))
}

/// Roll a run back: restore every recorded file and service state change
/// in reverse order. Returns one outcome per rule that had a record.
///
/// Rules marked `rollback_supported = false` still get their file snapshots
/// restored (they are always revertible) and are reported as
/// `partially_reverted`.
pub fn rollback(
    system: &dyn System,
    record: &RunRecord,
) -> Result<Vec<(String, RollbackOutcome, Vec<String>)>, JournalError> {
    let mut results = Vec::new();
    for rule in record.rules.iter().rev() {
        let mut notes = Vec::new();

        // Restore files in reverse order of modification.
        for backup in rule.files.iter().rev() {
            if backup.existed {
                let content = backup.content.clone().unwrap_or_default();
                system.write_file(&backup.path, &content)?;
                if let Some(mode) = backup.mode {
                    system.set_file_mode(&backup.path, mode)?;
                }
                if let (Some(owner), Some(group)) = (&backup.owner, &backup.group) {
                    system.set_file_owner(&backup.path, owner, group)?;
                }
                notes.push(format!("restored {}", backup.path));
            } else {
                match system.remove_file(&backup.path) {
                    Ok(()) => notes.push(format!("removed {}", backup.path)),
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(e) => return Err(e.into()),
                }
            }
        }

        // Revert service enable/disable to the recorded prior state.
        for op in rule.services.iter().rev() {
            match op.op.as_str() {
                "enable" => {
                    if op.was_enabled == Some(false) {
                        let _ = system.run_command(&[
                            "systemctl",
                            "disable",
                            "--now",
                            op.name.as_str(),
                        ]);
                        notes.push(format!("disabled service {}", op.name));
                    }
                }
                "disable" => {
                    if op.was_enabled == Some(true) {
                        let _ =
                            system.run_command(&["systemctl", "enable", "--now", op.name.as_str()]);
                        notes.push(format!("re-enabled service {}", op.name));
                    }
                }
                _ => notes.push(format!(
                    "service {} was {} (cannot be un-{})",
                    op.name, op.op, op.op
                )),
            }
        }

        if !rule.files.is_empty() || !rule.services.is_empty() {
            let outcome = if rule.rollback_supported {
                RollbackOutcome::Reverted
            } else {
                RollbackOutcome::PartiallyReverted
            };
            results.push((rule.id.clone(), outcome, notes));
        } else {
            results.push((rule.id.clone(), RollbackOutcome::NothingToDo, notes));
        }
    }
    Ok(results)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::system::{CommandOutput, MockSystem};

    fn sample_record() -> (MockSystem, RunRecord, String) {
        let system = MockSystem::new();
        let run = RunRecord {
            run_id: "r1".to_string(),
            started_at: "2026-02-14T10:00:00Z".to_string(),
            finished_at: "2026-02-14T10:01:00Z".to_string(),
            profile: "base".to_string(),
            dry_run: false,
            rules: vec![RuleRecord {
                id: "banner.legal".to_string(),
                title: "Banner".to_string(),
                severity: "low".to_string(),
                refs: Default::default(),
                status: RuleStatus::Fixed,
                message: "applied".to_string(),
                checks: vec![CheckEvidence {
                    summary: "banner file".to_string(),
                    passed: false,
                    detail: "missing".to_string(),
                }],
                post_checks: vec![CheckEvidence {
                    summary: "banner file".to_string(),
                    passed: true,
                    detail: "present".to_string(),
                }],
                files: vec![FileBackup {
                    path: "/etc/issue".to_string(),
                    existed: true,
                    content: Some("old banner\n".to_string()),
                    mode: Some(0o644),
                    owner: Some("root".to_string()),
                    group: Some("root".to_string()),
                }],
                services: vec![ServiceOp {
                    name: "ssh".to_string(),
                    op: "reload".to_string(),
                    was_enabled: None,
                }],
                commands: vec![CommandEvidence {
                    argv: "systemctl reload ssh".to_string(),
                    exit_code: 0,
                    stdout_excerpt: String::new(),
                    stderr_excerpt: String::new(),
                }],
                warnings: Vec::new(),
                rollback_supported: true,
            }],
        };
        let dir = "/var/lib/adarga/runs/r1".to_string();
        (system, run, dir)
    }

    #[test]
    fn manifest_roundtrip() {
        let (system, run, dir) = sample_record();
        save_manifest(&system, &dir, &run).unwrap();
        let loaded = load_manifest(&system, &dir).unwrap();
        assert_eq!(loaded.run_id, "r1");
        assert_eq!(loaded.rules.len(), 1);
        assert_eq!(loaded.rules[0].status, RuleStatus::Fixed);
        assert_eq!(loaded.applied_rule_ids(), vec!["banner.legal"]);
    }

    #[test]
    fn manifest_errors_on_missing_dir() {
        let system = MockSystem::new();
        assert!(load_manifest(&system, "/var/lib/adarga/runs/nope").is_err());
    }

    #[test]
    fn run_index_register_and_latest() {
        let system = MockSystem::new();
        assert!(latest_run_dir(&system, "/var/lib/adarga").is_none());
        register_run(&system, "/var/lib/adarga", "a").unwrap();
        register_run(&system, "/var/lib/adarga", "b").unwrap();
        // Idempotent registration.
        register_run(&system, "/var/lib/adarga", "a").unwrap();
        assert_eq!(
            latest_run_dir(&system, "/var/lib/adarga").unwrap(),
            "/var/lib/adarga/runs/b"
        );
        assert_eq!(list_runs(&system, "/var/lib/adarga"), vec!["a", "b"]);
    }

    #[test]
    fn rollback_restores_files_and_reports_service_notes() {
        let (system, run, _dir) = sample_record();
        system.add_file_mode("/etc/issue", "new banner\n", 0o600);

        let results = rollback(&system, &run).unwrap();
        assert_eq!(results.len(), 1);
        let (id, outcome, notes) = &results[0];
        assert_eq!(id, "banner.legal");
        assert_eq!(*outcome, RollbackOutcome::Reverted);
        assert!(notes.iter().any(|n| n.contains("restored /etc/issue")));
        assert_eq!(system.read_file("/etc/issue").unwrap(), "old banner\n");
        assert_eq!(system.file_mode("/etc/issue").unwrap(), 0o644);
        assert!(notes.iter().any(|n| n.contains("cannot be un-reload")));
    }

    #[test]
    fn rollback_removes_files_that_did_not_exist() {
        let mut system = MockSystem::new();
        system.add_command(
            &["systemctl", "disable", "--now", "cups"],
            CommandOutput::success(0),
        );
        let run = RunRecord {
            run_id: "r2".to_string(),
            started_at: String::new(),
            finished_at: String::new(),
            profile: "base".to_string(),
            dry_run: false,
            rules: vec![RuleRecord {
                id: "sudo.policy".to_string(),
                title: "sudo".to_string(),
                severity: "medium".to_string(),
                refs: Default::default(),
                status: RuleStatus::Fixed,
                message: String::new(),
                checks: Vec::new(),
                post_checks: Vec::new(),
                files: vec![FileBackup {
                    path: "/etc/sudoers.d/10-hardening".to_string(),
                    existed: false,
                    content: None,
                    mode: None,
                    owner: None,
                    group: None,
                }],
                services: vec![ServiceOp {
                    name: "cups".to_string(),
                    op: "disable".to_string(),
                    was_enabled: Some(true),
                }],
                commands: Vec::new(),
                warnings: Vec::new(),
                rollback_supported: true,
            }],
        };

        // Simulate the applied state.
        system.add_file("/etc/sudoers.d/10-hardening", "Defaults env_reset\n");

        let results = rollback(&system, &run).unwrap();
        let (id, outcome, notes) = &results[0];
        assert_eq!(id, "sudo.policy");
        assert_eq!(*outcome, RollbackOutcome::Reverted);
        assert!(!system.file_exists("/etc/sudoers.d/10-hardening"));
        // cups was enabled before the run: rollback re-enables it.
        assert!(system
            .commands_run()
            .iter()
            .any(|argv| argv == &vec!["systemctl", "enable", "--now", "cups"]));
        assert!(notes.iter().any(|n| n.contains("cups")));
    }

    #[test]
    fn rollback_marks_non_revertible_rules_partial() {
        let system = MockSystem::new();
        let run = RunRecord {
            run_id: "r3".to_string(),
            started_at: String::new(),
            finished_at: String::new(),
            profile: "base".to_string(),
            dry_run: false,
            rules: vec![RuleRecord {
                id: "clamav.daemon".to_string(),
                title: "ClamAV".to_string(),
                severity: "medium".to_string(),
                refs: Default::default(),
                status: RuleStatus::Fixed,
                message: String::new(),
                checks: Vec::new(),
                post_checks: Vec::new(),
                files: vec![FileBackup {
                    path: "/etc/clamav/clamd.conf".to_string(),
                    existed: true,
                    content: Some("original\n".to_string()),
                    mode: Some(0o644),
                    owner: Some("root".to_string()),
                    group: Some("root".to_string()),
                }],
                services: Vec::new(),
                commands: Vec::new(),
                warnings: Vec::new(),
                rollback_supported: false,
            }],
        };
        system.add_file("/etc/clamav/clamd.conf", "changed\n");
        let results = rollback(&system, &run).unwrap();
        assert_eq!(results[0].1, RollbackOutcome::PartiallyReverted);
        // The file snapshot is still restored.
        assert_eq!(
            system.read_file("/etc/clamav/clamd.conf").unwrap(),
            "original\n"
        );
    }

    #[test]
    fn run_ids_are_compact_and_unique_per_process() {
        let a = new_run_id();
        let b = new_run_id();
        assert!(a.contains(&format!("-p{}", std::process::id())));
        assert_ne!(a, b);
        // Compact shape: 14 digits + `Z` + `-p<digits>` + `-<sequence>`.
        assert!(a.len() < 40, "{a}");
    }
}
