// SPDX-License-Identifier: Apache-2.0
//! Focused pre-flight tests: missing key, root excluded, cancellation,
//! non-interactive without verification, and the valid confirmed case.
//! Everything runs against `MockSystem` (no root, no real host).

use super::*;
use crate::config::ResolvedProfile;
use crate::engine::{apply, audit, ApplyOptions};
use crate::journal::RuleStatus;
use crate::rule::Rule;
use crate::system::{CommandOutput, MockSystem};

const STATE_ROOT: &str = "/var/lib/adarga";
const DROP_IN: &str = "/etc/ssh/sshd_config.d/00-hardening.conf";
const OPERATOR_KEYS: &str = "/home/operator/.ssh/authorized_keys";
const PUBLIC_KEY: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOperatorKeyFixtureForAdargaTests000000000 operator@laptop";

fn sshd_effective(extra: &str) -> CommandOutput {
    CommandOutput::with_stdout(
        0,
        format!(
            "pubkeyauthentication yes\nauthorizedkeysfile .ssh/authorized_keys .ssh/authorized_keys2\n{extra}"
        ),
    )
}

fn base_system_with_key() -> MockSystem {
    let mut system = MockSystem::new();
    system.add_file(
        "/etc/passwd",
        "root:x:0:0:root:/root:/bin/bash\noperator:x:1000:1000:Operator:/home/operator:/bin/bash\n",
    );
    system.add_file(
        "/etc/group",
        "root:x:0:\nsudo:x:27:operator\noperator:x:1000:\n",
    );
    system.add_file("/etc/hostname", "server1\n");
    system.add_file_mode(OPERATOR_KEYS, format!("{PUBLIC_KEY}\n"), 0o600);
    system.add_command(&["sshd", "-T"], sshd_effective(""));
    system.add_command(&["systemctl", "reload", "ssh"], CommandOutput::success(0));
    system
}

fn base_system_without_key() -> MockSystem {
    let mut system = MockSystem::new();
    system.add_file(
        "/etc/passwd",
        "root:x:0:0:root:/root:/bin/bash\noperator:x:1000:1000:Operator:/home/operator:/bin/bash\n",
    );
    system.add_file(
        "/etc/group",
        "root:x:0:\nsudo:x:27:operator\noperator:x:1000:\n",
    );
    system.add_file("/etc/hostname", "server1\n");
    system.add_command(&["sshd", "-T"], sshd_effective(""));
    system.add_command(&["systemctl", "reload", "ssh"], CommandOutput::success(0));
    system
}

fn base_profile() -> ResolvedProfile {
    ResolvedProfile {
        name: "base".to_string(),
        skip_rules: Vec::new(),
        rule_params: Default::default(),
    }
}

fn ssh_rule() -> Rule {
    Rule::from_toml_str(
        r#"
schema = 1
id = "ssh.hardening"
title = "OpenSSH hardening"
description = "Test fixture mirroring the ssh.hardening drop-in."
severity = "high"
preflight = "ssh_access"

[params.ssh]
allow_users = []

[[audit.checks]]
type = "file_contains"
path = "/etc/ssh/sshd_config.d/00-hardening.conf"
all = ["PermitRootLogin no"]

[[apply.actions]]
type = "write_file"
path = "/etc/ssh/sshd_config.d/00-hardening.conf"
mode = "0600"
content = "PermitRootLogin no\n"

[[apply.actions]]
type = "reload_service"
name = "ssh"
"#,
    )
    .unwrap()
}

fn apply_options(ssh_access: Option<SshAccessConfirmation>, dry_run: bool) -> ApplyOptions {
    ApplyOptions {
        profile_name: "base".to_string(),
        dry_run,
        only: None,
        state_root: STATE_ROOT.to_string(),
        ssh_access,
    }
}

fn confirmed(account: &str) -> Option<SshAccessConfirmation> {
    Some(SshAccessConfirmation {
        account: Some(account.to_string()),
        verified: true,
    })
}

fn reload_ran(system: &MockSystem) -> bool {
    system
        .commands_run()
        .iter()
        .any(|argv| argv.iter().any(|part| part == "reload"))
}

#[derive(Debug)]
enum ScriptStep {
    Choose(Option<usize>),
    Confirm(Option<bool>),
}

struct ScriptedPrompter {
    steps: std::collections::VecDeque<ScriptStep>,
    shown: Vec<String>,
    prompts: Vec<(String, Vec<String>)>,
}

impl ScriptedPrompter {
    fn new(steps: Vec<ScriptStep>) -> Self {
        Self {
            steps: steps.into(),
            shown: Vec::new(),
            prompts: Vec::new(),
        }
    }

    fn shown_text(&self) -> String {
        self.shown.join("\n")
    }
}

impl SshAccessPrompter for ScriptedPrompter {
    fn show(&mut self, text: &str) {
        self.shown.push(text.to_string());
    }

    fn choose(&mut self, prompt: &str, options: &[String]) -> Result<Option<usize>, String> {
        self.prompts.push((prompt.to_string(), options.to_vec()));
        match self.steps.pop_front() {
            Some(ScriptStep::Choose(value)) => Ok(value),
            Some(other) => Err(format!("expected a choose step, got {other:?}")),
            None => Err("scripted prompter ran out of steps".to_string()),
        }
    }

    fn confirm(&mut self, _prompt: &str) -> Result<Option<bool>, String> {
        match self.steps.pop_front() {
            Some(ScriptStep::Confirm(value)) => Ok(value),
            Some(other) => Err(format!("expected a confirm step, got {other:?}")),
            None => Err("scripted prompter ran out of steps".to_string()),
        }
    }
}

// --- missing key ---------------------------------------------------------

#[test]
fn missing_key_fails_closed_without_writing_drop_in_or_reloading() {
    let system = base_system_without_key();
    let params = toml::Table::new();

    let error = enforce(&system, &params, confirmed("operator").as_ref()).unwrap_err();
    assert!(
        error.contains("no usable public key"),
        "unexpected error: {error}"
    );

    let outcome = apply(
        &system,
        &[ssh_rule()],
        &base_profile(),
        &params,
        &apply_options(confirmed("operator"), false),
    )
    .unwrap();
    assert_eq!(outcome.records[0].status, RuleStatus::Failed);
    assert!(outcome.records[0].message.contains("public key"));
    assert!(!system.file_exists(DROP_IN));
    assert!(!reload_ran(&system));
}

#[test]
fn interactive_flow_without_key_lets_the_operator_skip_the_rule() {
    let system = base_system_without_key();
    let params = toml::Table::new();
    // Account choice first, then the key menu without a key:
    // [Enroll guidance, Skip, Cancel].
    let mut prompter = ScriptedPrompter::new(vec![
        ScriptStep::Choose(Some(0)),
        ScriptStep::Choose(Some(1)),
    ]);

    let outcome = run_interactive_flow(&system, &params, &mut prompter).unwrap();
    assert_eq!(outcome, PreflightOutcome::SkipRule);
    assert!(!system.file_exists(DROP_IN));
    assert!(!system.file_exists(OPERATOR_KEYS));
    assert!(!reload_ran(&system));
}

// --- root excluded -------------------------------------------------------

#[test]
fn root_is_excluded_from_selection_and_enforcement() {
    let system = base_system_with_key();
    // Even when root is listed in the sudo group it is never offered.
    system.add_file(
        "/etc/group",
        "root:x:0:root\nsudo:x:27:root,operator\noperator:x:1000:\n",
    );
    let params = toml::Table::new();

    let accounts = sudo_accounts(&system);
    assert_eq!(accounts, vec!["operator".to_string()]);
    assert!(!accounts.iter().any(|account| account == "root"));

    let error = check_local_requirements(&system, &params, Some("root")).unwrap_err();
    assert!(
        error.contains("root") && error.contains("excluded"),
        "{error}"
    );

    let error = enforce(&system, &params, confirmed("root").as_ref()).unwrap_err();
    assert!(error.contains("excluded"), "{error}");

    let outcome = apply(
        &system,
        &[ssh_rule()],
        &base_profile(),
        &params,
        &apply_options(confirmed("root"), false),
    )
    .unwrap();
    assert_eq!(outcome.records[0].status, RuleStatus::Failed);
    assert!(!system.file_exists(DROP_IN));
    assert!(!reload_ran(&system));

    // The interactive selection menu never contains root.
    let mut prompter = ScriptedPrompter::new(vec![
        ScriptStep::Choose(Some(0)),
        // Existing key: Reuse, Enroll guidance, Skip, Cancel -> index 2.
        ScriptStep::Choose(Some(2)),
    ]);
    let outcome = run_interactive_flow(&system, &params, &mut prompter).unwrap();
    assert_eq!(outcome, PreflightOutcome::SkipRule);
    let (_, options) = &prompter.prompts[0];
    assert!(
        options.iter().all(|option| !option.contains("root")),
        "root must not be offered: {options:?}"
    );
}

// --- cancellation --------------------------------------------------------

#[test]
fn cancellation_applies_nothing_and_touches_nothing() {
    let system = base_system_with_key();
    let params = toml::Table::new();

    // Cancelling at the account selection.
    let mut prompter = ScriptedPrompter::new(vec![ScriptStep::Choose(None)]);
    assert_eq!(
        run_interactive_flow(&system, &params, &mut prompter).unwrap(),
        PreflightOutcome::Cancelled
    );

    // Cancelling from the key menu (with existing key: Reuse, Enroll
    // guidance, Skip, Cancel -> index 3).
    let mut prompter = ScriptedPrompter::new(vec![
        ScriptStep::Choose(Some(0)),
        ScriptStep::Choose(Some(3)),
    ]);
    assert_eq!(
        run_interactive_flow(&system, &params, &mut prompter).unwrap(),
        PreflightOutcome::Cancelled
    );

    // Cancelling at the verification confirmation.
    let mut prompter = ScriptedPrompter::new(vec![
        ScriptStep::Choose(Some(0)),
        ScriptStep::Choose(Some(0)),
        ScriptStep::Confirm(None),
    ]);
    assert_eq!(
        run_interactive_flow(&system, &params, &mut prompter).unwrap(),
        PreflightOutcome::Cancelled
    );

    assert!(!system.file_exists(DROP_IN));
    assert!(!reload_ran(&system));
    assert_eq!(
        system.read_file(OPERATOR_KEYS).unwrap(),
        format!("{PUBLIC_KEY}\n")
    );
}

// --- non-interactive without verification --------------------------------

#[test]
fn non_interactive_without_verification_fails_safely() {
    let system = base_system_with_key();
    let params = toml::Table::new();
    let rules = vec![ssh_rule()];

    // No confirmation at all.
    let outcome = apply(
        &system,
        &rules,
        &base_profile(),
        &params,
        &apply_options(None, false),
    )
    .unwrap();
    assert_eq!(outcome.records[0].status, RuleStatus::Failed);
    assert!(
        outcome.records[0].message.contains("explicit confirmation"),
        "{}",
        outcome.records[0].message
    );
    assert!(!system.file_exists(DROP_IN));
    assert!(!reload_ran(&system));

    // Account given but the test was not confirmed (flag missing).
    let unconfirmed = Some(SshAccessConfirmation {
        account: Some("operator".to_string()),
        verified: false,
    });
    let outcome = apply(
        &system,
        &rules,
        &base_profile(),
        &params,
        &apply_options(unconfirmed, false),
    )
    .unwrap();
    assert_eq!(outcome.records[0].status, RuleStatus::Failed);
    assert!(
        outcome.records[0]
            .message
            .contains("not been explicitly confirmed"),
        "{}",
        outcome.records[0].message
    );
    assert!(!system.file_exists(DROP_IN));
    assert!(!reload_ran(&system));

    // Confirmation without an account cannot be checked either.
    let no_account = Some(SshAccessConfirmation {
        account: None,
        verified: true,
    });
    let outcome = apply(
        &system,
        &rules,
        &base_profile(),
        &params,
        &apply_options(no_account, false),
    )
    .unwrap();
    assert_eq!(outcome.records[0].status, RuleStatus::Failed);
    assert!(outcome.records[0].message.contains("--ssh-access-user"));
    assert!(!system.file_exists(DROP_IN));
    assert!(!reload_ran(&system));
}

#[test]
fn audit_and_dry_run_stay_read_only_without_preflight() {
    let system = base_system_without_key();
    let params = toml::Table::new();
    let rules = vec![ssh_rule()];

    let audit_outcome = audit(&system, &rules, &base_profile(), &params, None).unwrap();
    assert!(!audit_outcome.all_passed());
    assert!(!system.file_exists(DROP_IN));
    assert!(!reload_ran(&system));

    let outcome = apply(
        &system,
        &rules,
        &base_profile(),
        &params,
        &apply_options(None, true),
    )
    .unwrap();
    assert_eq!(outcome.records[0].status, RuleStatus::Planned);
    assert!(!system.file_exists(DROP_IN));
    assert!(!reload_ran(&system));
}

// --- valid case ----------------------------------------------------------

#[test]
fn confirmed_account_with_key_passes_and_applies() {
    let system = base_system_with_key();
    let params = toml::Table::new();
    let rules = vec![ssh_rule()];

    let outcome = apply(
        &system,
        &rules,
        &base_profile(),
        &params,
        &apply_options(confirmed("operator"), false),
    )
    .unwrap();
    assert_eq!(outcome.records[0].status, RuleStatus::Fixed);
    assert_eq!(system.read_file(DROP_IN).unwrap(), "PermitRootLogin no\n");
    assert!(reload_ran(&system));
}

#[test]
fn interactive_valid_case_reuses_existing_key_without_writing_anything() {
    let system = base_system_with_key();
    let params = toml::Table::new();
    let files_before = system.files.borrow().len();
    // Account, reuse the existing key (index 0), confirm the verification.
    let mut prompter = ScriptedPrompter::new(vec![
        ScriptStep::Choose(Some(0)),
        ScriptStep::Choose(Some(0)),
        ScriptStep::Confirm(Some(true)),
    ]);

    let outcome = run_interactive_flow(&system, &params, &mut prompter).unwrap();
    let approved = match outcome {
        PreflightOutcome::Approved(confirmation) => confirmation,
        other => panic!("expected approval, got {other:?}"),
    };
    assert_eq!(approved.account.as_deref(), Some("operator"));
    assert!(approved.verified);

    let shown = prompter.shown_text();
    // Verification command forces public key auth, disables multiplexing
    // and checks sudo.
    assert!(shown.contains("PubkeyAuthentication=yes"), "{shown}");
    assert!(
        shown.contains("PreferredAuthentications=publickey"),
        "{shown}"
    );
    assert!(shown.contains("PasswordAuthentication=no"), "{shown}");
    assert!(shown.contains("ControlMaster=no"), "{shown}");
    assert!(shown.contains("ControlPath=none"), "{shown}");
    assert!(shown.contains("ControlPersist=no"), "{shown}");
    assert!(shown.contains("operator@server1"), "{shown}");
    assert!(shown.contains("sudo id -u"), "{shown}");
    // Human confirmation is distinguished from real verification.
    assert!(shown.contains("human confirmation"), "{shown}");
    // The flow never writes files or touches the account's key material.
    assert_eq!(system.files.borrow().len(), files_before);
    assert!(!system.file_exists(DROP_IN));

    // The approved confirmation lets the engine apply the rule.
    let outcome = apply(
        &system,
        &[ssh_rule()],
        &base_profile(),
        &params,
        &apply_options(Some(approved), false),
    )
    .unwrap();
    assert_eq!(outcome.records[0].status, RuleStatus::Fixed);
    assert!(reload_ran(&system));
}

#[test]
fn allow_users_and_effective_openssh_state_are_considered() {
    let params = toml::Table::new();

    // Rule parameter AllowUsers excludes the operator.
    let system = base_system_with_key();
    let mut restricted = toml::Table::new();
    let mut ssh = toml::Table::new();
    ssh.insert(
        "allow_users".to_string(),
        toml::Value::Array(vec![toml::Value::String("alice".to_string())]),
    );
    restricted.insert("ssh".to_string(), toml::Value::Table(ssh));
    let error = check_local_requirements(&system, &restricted, Some("operator")).unwrap_err();
    assert!(error.contains("ssh.allow_users"), "{error}");
    let outcome = apply(
        &system,
        &[ssh_rule()],
        &base_profile(),
        &restricted,
        &apply_options(confirmed("operator"), false),
    )
    .unwrap();
    assert_eq!(outcome.records[0].status, RuleStatus::Failed);
    assert!(!system.file_exists(DROP_IN));
    assert!(!reload_ran(&system));

    // Effective sshd AllowUsers from another drop-in excludes the operator.
    let mut system = base_system_with_key();
    system.add_command(&["sshd", "-T"], sshd_effective("allowusers alice\n"));
    let error = check_local_requirements(&system, &params, Some("operator")).unwrap_err();
    assert!(error.contains("effective OpenSSH AllowUsers"), "{error}");

    // Effective pubkey authentication disabled.
    let mut system = base_system_with_key();
    system.add_command(
        &["sshd", "-T"],
        CommandOutput::with_stdout(
            0,
            "pubkeyauthentication no\nauthorizedkeysfile .ssh/authorized_keys\n",
        ),
    );
    let error = check_local_requirements(&system, &params, Some("operator")).unwrap_err();
    assert!(
        error.contains("disables public key authentication"),
        "{error}"
    );

    // sshd -T unavailable: fail closed.
    let mut system = base_system_with_key();
    system.add_command(&["sshd", "-T"], CommandOutput::with_stdout(255, ""));
    let error = check_local_requirements(&system, &params, Some("operator")).unwrap_err();
    assert!(error.contains("sshd -T"), "{error}");

    // Account must have sudo.
    let system = base_system_with_key();
    system.add_file("/etc/group", "root:x:0:\noperator:x:1000:\n");
    let error = check_local_requirements(&system, &params, Some("operator")).unwrap_err();
    assert!(error.contains("no sudo rights"), "{error}");
    assert!(sudo_accounts(&system).is_empty());
}

#[test]
fn sudo_detection_falls_back_to_sudo_query_for_cloud_init_style_drop_ins() {
    let mut system = MockSystem::new();
    system.add_file(
        "/etc/passwd",
        "root:x:0:0:root:/root:/bin/bash\nubuntu:x:1000:1000:Ubuntu:/home/ubuntu:/bin/bash\n",
    );
    system.add_file("/etc/group", "root:x:0:\nubuntu:x:1000:\n");
    system.add_file(
        "/etc/sudoers.d/90-cloud-init-users",
        "ubuntu ALL=(ALL) NOPASSWD:ALL\n",
    );
    system.add_command(&["sudo", "-l", "-U", "ubuntu"], CommandOutput::success(0));
    assert_eq!(sudo_accounts(&system), vec!["ubuntu".to_string()]);
}

#[test]
fn enrollment_guidance_covers_account_without_ssh_dir_and_writes_nothing() {
    let system = base_system_without_key();
    let params = toml::Table::new();
    // There is no ~/.ssh directory and no authorized_keys for the account.
    assert!(!system.file_exists(OPERATOR_KEYS));
    let files_before = system.files.borrow().len();

    // The missing key fails closed with guidance to enroll one.
    let error = check_local_requirements(&system, &params, Some("operator")).unwrap_err();
    assert!(error.contains("no usable public key"), "{error}");

    // Account, enroll guidance, decline (nothing enrolled), then skip.
    // Menu without key: [Enroll guidance, Skip, Cancel].
    let mut prompter = ScriptedPrompter::new(vec![
        ScriptStep::Choose(Some(0)),
        ScriptStep::Choose(Some(0)),
        ScriptStep::Confirm(Some(false)),
        ScriptStep::Choose(Some(1)),
    ]);
    let outcome = run_interactive_flow(&system, &params, &mut prompter).unwrap();
    assert_eq!(outcome, PreflightOutcome::SkipRule);

    let shown = prompter.shown_text();
    // Client-side enrollment with ssh-copy-id while access still exists.
    assert!(shown.contains("ssh-copy-id -i"), "{shown}");
    assert!(shown.contains("ssh-keygen -t ed25519"), "{shown}");
    // Console enrollment run as the account itself, never as root writes.
    assert!(shown.contains("sudo -iu operator"), "{shown}");
    assert!(shown.contains("install -d -m 700 ~/.ssh"), "{shown}");
    assert!(shown.contains("authorized_keys"), "{shown}");
    assert!(shown.contains("does not write key files"), "{shown}");
    // Absence of ~/.ssh is handled without creating or chmodding anything.
    assert_eq!(system.files.borrow().len(), files_before);
    assert!(!system.file_exists(OPERATOR_KEYS));
    assert!(!system.file_exists("/home/operator/.ssh"));
}

#[test]
fn authorized_keys_file_none_or_unsupported_is_not_replaced_by_a_default() {
    let mut system = base_system_with_key();
    let params = toml::Table::new();

    // `none`: OpenSSH accepts no authorized keys file; do not invent one.
    system.add_command(
        &["sshd", "-T"],
        CommandOutput::with_stdout(0, "pubkeyauthentication yes\nauthorizedkeysfile none\n"),
    );
    let error = check_local_requirements(&system, &params, Some("operator")).unwrap_err();
    assert!(error.contains("AuthorizedKeysFile is `none`"), "{error}");

    // An unsupported expansion (`%U`) is not resolved to a default either.
    let mut system = base_system_with_key();
    system.add_command(
        &["sshd", "-T"],
        CommandOutput::with_stdout(
            0,
            "pubkeyauthentication yes\nauthorizedkeysfile %U/.ssh/authorized_keys\n",
        ),
    );
    let error = check_local_requirements(&system, &params, Some("operator")).unwrap_err();
    assert!(error.contains("expansion adarga cannot verify"), "{error}");

    // No directive reported: OpenSSH's real default applies and is checked.
    let mut system = base_system_with_key();
    system.add_command(
        &["sshd", "-T"],
        CommandOutput::with_stdout(0, "pubkeyauthentication yes\n"),
    );
    let access = check_local_requirements(&system, &params, Some("operator")).unwrap();
    assert_eq!(
        access.authorized_keys_paths,
        vec![OPERATOR_KEYS.to_string()]
    );
}

#[test]
fn allow_users_account_at_origin_is_never_accepted_by_name_alone() {
    let system = base_system_with_key();

    // New rule parameter with user@origin cannot be validated: fail closed.
    let mut origin_params = toml::Table::new();
    let mut ssh = toml::Table::new();
    ssh.insert(
        "allow_users".to_string(),
        toml::Value::Array(vec![toml::Value::String("operator@10.0.0.5".to_string())]),
    );
    origin_params.insert("ssh".to_string(), toml::Value::Table(ssh));
    let error = check_local_requirements(&system, &origin_params, Some("operator")).unwrap_err();
    assert!(error.contains("origin adarga cannot verify"), "{error}");
    assert!(error.contains("operator@10.0.0.5"), "{error}");
    let outcome = apply(
        &system,
        &[ssh_rule()],
        &base_profile(),
        &origin_params,
        &apply_options(confirmed("operator"), false),
    )
    .unwrap();
    assert_eq!(outcome.records[0].status, RuleStatus::Failed);
    assert!(!system.file_exists(DROP_IN));
    assert!(!reload_ran(&system));

    // Effective OpenSSH AllowUsers with user@origin fails closed the same way.
    let mut effective_origin = base_system_with_key();
    effective_origin.add_command(
        &["sshd", "-T"],
        sshd_effective("allowusers operator@10.0.0.5\n"),
    );
    let params = toml::Table::new();
    let error = check_local_requirements(&effective_origin, &params, Some("operator")).unwrap_err();
    assert!(error.contains("origin adarga cannot verify"), "{error}");

    // The plain account name is accepted from any origin.
    let mut plain = base_system_with_key();
    plain.add_command(&["sshd", "-T"], sshd_effective("allowusers operator\n"));
    let mut plain_params = toml::Table::new();
    let mut ssh = toml::Table::new();
    ssh.insert(
        "allow_users".to_string(),
        toml::Value::Array(vec![toml::Value::String("operator".to_string())]),
    );
    plain_params.insert("ssh".to_string(), toml::Value::Table(ssh));
    assert!(check_local_requirements(&plain, &plain_params, Some("operator")).is_ok());
}

#[test]
fn preflight_is_reserved_for_ssh_hardening() {
    let result = Rule::from_toml_str(
        r#"
schema = 1
id = "banner.legal"
title = "Banner"
description = "Banner rule without ssh hardening."
severity = "low"
preflight = "ssh_access"

[[audit.checks]]
type = "file_exists"
path = "/etc/issue"

[[apply.actions]]
type = "write_file"
path = "/etc/issue"
mode = "0644"
content = "banner\n"
"#,
    );
    assert!(result.is_err());
}
