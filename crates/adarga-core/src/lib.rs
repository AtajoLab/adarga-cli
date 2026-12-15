// SPDX-License-Identifier: Apache-2.0
//! adarga-core: the rule engine behind the `adarga` hardening CLI.

pub mod config;
pub mod engine;
pub mod journal;
pub mod protected;
pub mod render;
pub mod report;
pub mod rule;
pub mod ssh_access;
pub mod system;

pub use config::{
    deep_merge, load_config_table, resolve_params, ConfigError, Profile, ResolvedProfile,
};
pub use engine::{
    apply, apply_with_progress, audit, audit_with_progress, parse_ufw_status, selected_rule_ids,
    ApplyOptions, ApplyOutcome, AuditOutcome, EngineError, Phase, ProgressEvent, SnapshotKind,
    UfwDefaults,
};
pub use journal::{
    is_rolled_back, latest_run_dir, list_runs, load_manifest, mark_rolled_back, new_run_id,
    register_run, rollback, run_dir, save_manifest, CheckEvidence, CommandEvidence, FileBackup,
    JournalError, RollbackOutcome, RuleRecord, RuleStatus, RunRecord, ServiceOp,
};
pub use render::{render, render_when, RenderError};
pub use report::{
    count_statuses, html_escape, render_run, render_run_with, render_text, render_text_with,
    ReportError, StatusCounts, TextReportOptions, TEXT_WIDTH,
};
pub use rule::{
    Action, Apply, Audit, Check, CommandExpect, FailurePolicy, Packages, Preflight, Refs, Rule,
    RuleError, RuleGuard, Severity, Validate, ValidateMode, RULE_SCHEMA_VERSION,
};
pub use ssh_access::{
    check_local_requirements, client_key_commands, enforce, enrollment_guidance, sudo_accounts,
    validate_public_key_line, verification_commands, LocalAccess, PreflightOutcome,
    SshAccessConfirmation, SshAccessPrompter,
};
pub use system::{
    CommandOutput, FileOwner, LockHandle, MockFile, MockSystem, RealSystem, System, SystemError,
};
