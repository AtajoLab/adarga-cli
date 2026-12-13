// SPDX-License-Identifier: Apache-2.0
//! Engine unit tests: all hermetic through `MockSystem`, no root needed.

use super::*;
use crate::config::ResolvedProfile;
use crate::journal;
use crate::rule::Rule;
use crate::system::{CommandOutput, MockSystem};

const STATE_ROOT: &str = "/var/lib/adarga";

fn base_profile() -> ResolvedProfile {
    ResolvedProfile {
        name: "base".to_string(),
        skip_rules: Vec::new(),
        rule_params: Default::default(),
    }
}

fn empty_config() -> toml::Table {
    toml::Table::new()
}

fn banner_rule() -> Rule {
    Rule::from_toml_str(
        r#"
id = "banner.legal"
title = "Legal banner"
description = "Deploys the legal warning banner."
severity = "low"
rollback_supported = true

[[audit.checks]]
type = "file_contains"
path = "/etc/issue"
all = ["Authorized uses only"]

[[apply.actions]]
type = "write_file"
path = "/etc/issue"
content = "Authorized uses only. All activity may be monitored.\n"
mode = "0644"
"#,
    )
    .unwrap()
}

fn opts(only: Option<Vec<String>>, dry_run: bool) -> ApplyOptions {
    ApplyOptions {
        profile_name: "base".to_string(),
        dry_run,
        only,
        state_root: STATE_ROOT.to_string(),
    }
}

#[test]
fn audit_passes_and_fails_from_fixtures() {
    let system = MockSystem::new();
    let rules = vec![banner_rule()];

    // Missing banner -> failed audit with evidence.
    let outcome = audit(&system, &rules, &base_profile(), &empty_config(), None).unwrap();
    assert_eq!(outcome.records.len(), 1);
    assert_eq!(outcome.records[0].status, RuleStatus::Failed);
    assert!(!outcome.all_passed());
    assert_eq!(outcome.failed().len(), 1);
    assert_eq!(outcome.non_compliant().len(), 1);

    // With the banner in place -> pass.
    system.add_file("/etc/issue", "Authorized uses only. Hello.\n");
    let outcome = audit(&system, &rules, &base_profile(), &empty_config(), None).unwrap();
    assert!(outcome.all_passed());
    assert_eq!(outcome.records[0].status, RuleStatus::Pass);
}

#[test]
fn audit_respects_profile_skips_and_container_safety() {
    let mut system = MockSystem::new();
    let mut unsafe_rule = banner_rule();
    unsafe_rule.id = "sysctl.ip_forward_off".to_string();
    unsafe_rule.safe_in_container = false;

    let mut profile = base_profile();
    profile.skip_rules = vec!["banner.legal".to_string()];
    let rules = vec![banner_rule(), unsafe_rule];

    // Container host: the container-unsafe rule is skipped.
    system.container = true;
    let outcome = audit(&system, &rules, &profile, &empty_config(), None).unwrap();
    let by_id = |id: &str| outcome.records.iter().find(|r| r.id == id).unwrap().clone();
    assert_eq!(by_id("banner.legal").status, RuleStatus::Skipped);
    assert!(by_id("banner.legal").message.contains("excluded"));
    assert_eq!(by_id("sysctl.ip_forward_off").status, RuleStatus::Skipped);
    assert!(by_id("sysctl.ip_forward_off").message.contains("container"));

    // Skipped rules do not count as failures.
    assert!(outcome.all_passed());

    // On a bare host the unsafe rule runs again.
    system.container = false;
    let outcome = audit(&system, &rules, &base_profile(), &empty_config(), None).unwrap();
    assert_eq!(outcome.records[0].status, RuleStatus::Failed);
}

#[test]
fn apply_is_idempotent_and_journalled_and_rollback_restores() {
    let system = MockSystem::new();
    system.add_file_mode("/etc/issue", "Welcome to the server.\n", 0o644);
    let rules = vec![banner_rule()];

    // First run: remediated, backed up, journal written.
    let outcome = apply(
        &system,
        &rules,
        &base_profile(),
        &empty_config(),
        &opts(None, false),
    )
    .unwrap();
    assert_eq!(outcome.records[0].status, RuleStatus::Fixed);
    assert!(system
        .read_file("/etc/issue")
        .unwrap()
        .contains("Authorized uses only"));
    let run_id = outcome.run_id.clone().unwrap();
    let run_dir = journal::run_dir(STATE_ROOT, &run_id);
    let record = journal::load_manifest(&system, &run_dir).unwrap();
    assert_eq!(record.rules[0].files.len(), 1);
    assert_eq!(
        record.rules[0].files[0].content.as_deref(),
        Some("Welcome to the server.\n")
    );

    // Second run: already compliant, no actions.
    let outcome = apply(
        &system,
        &rules,
        &base_profile(),
        &empty_config(),
        &opts(None, false),
    )
    .unwrap();
    assert_eq!(outcome.records[0].status, RuleStatus::Pass);
    assert_eq!(outcome.records[0].message, "already compliant");
    assert!(outcome.records[0].commands.is_empty());

    // Rollback restores the original banner and mode.
    let results = journal::rollback(&system, &record).unwrap();
    assert_eq!(results[0].1, journal::RollbackOutcome::Reverted);
    assert_eq!(
        system.read_file("/etc/issue").unwrap(),
        "Welcome to the server.\n"
    );
    assert_eq!(system.file_mode("/etc/issue").unwrap(), 0o644);
}

#[test]
fn dry_run_plans_without_mutating() {
    let system = MockSystem::new();
    system.add_file("/etc/issue", "Welcome.\n");
    let rules = vec![banner_rule()];

    let outcome = apply(
        &system,
        &rules,
        &base_profile(),
        &empty_config(),
        &opts(None, true),
    )
    .unwrap();
    assert_eq!(outcome.records[0].status, RuleStatus::Planned);
    assert!(outcome.records[0].message.contains("write /etc/issue"));
    assert!(outcome.records[0].message.contains("Authorized uses only"));
    assert!(outcome.run_id.is_none());

    // Nothing changed on the "host".
    assert_eq!(system.read_file("/etc/issue").unwrap(), "Welcome.\n");
    assert!(system.commands_run().is_empty());
    // No run was registered.
    assert!(journal::latest_run_dir(&system, STATE_ROOT).is_none());
}

#[test]
fn write_file_validates_before_install_and_refuses_on_failure() {
    let mut system = MockSystem::new();
    system.add_file_mode("/etc/sudoers.d/10-hardening", "Defaults env_reset\n", 0o440);
    // visudo refuses the candidate content.
    system.add_command_prefix(
        &["visudo", "-cf"],
        CommandOutput {
            exit_code: 1,
            stdout: String::new(),
            stderr: "parse error in candidate".to_string(),
        },
    );

    let rule = Rule::from_toml_str(
        r#"
id = "sudo.policy"
title = "sudo policy"
description = "Hardens sudo defaults."
severity = "medium"

[[audit.checks]]
type = "file_contains"
path = "/etc/sudoers.d/10-hardening"
all = ["Defaults log_input"]

[[apply.actions]]
type = "write_file"
path = "/etc/sudoers.d/10-hardening"
content = "Defaults log_input\n"
mode = "0440"
validate = { command = ["visudo", "-cf", "{path}"], mode = "before" }
"#,
    )
    .unwrap();
    let rules = vec![rule];

    let outcome = apply(
        &system,
        &rules,
        &base_profile(),
        &empty_config(),
        &opts(None, false),
    )
    .unwrap();
    assert_eq!(outcome.records[0].status, RuleStatus::Failed);
    assert!(outcome.records[0].message.contains("validation failed"));
    // The original file was never touched.
    assert_eq!(
        system.read_file("/etc/sudoers.d/10-hardening").unwrap(),
        "Defaults env_reset\n"
    );
}

#[test]
fn write_file_validates_before_install_and_succeeds() {
    let mut system = MockSystem::new();
    system.add_command_prefix(
        &["visudo", "-cf"],
        CommandOutput::with_stdout(0, "parsed OK\n"),
    );

    let rule = Rule::from_toml_str(
        r#"
id = "sudo.policy"
title = "sudo policy"
description = "Hardens sudo defaults."
severity = "medium"

[[audit.checks]]
type = "file_contains"
path = "/etc/sudoers.d/10-hardening"
all = ["Defaults log_input"]

[[apply.actions]]
type = "write_file"
path = "/etc/sudoers.d/10-hardening"
content = "Defaults log_input\n"
mode = "0440"
validate = { command = ["visudo", "-cf", "{path}"], mode = "before" }
"#,
    )
    .unwrap();

    let outcome = apply(
        &system,
        &[rule],
        &base_profile(),
        &empty_config(),
        &opts(None, false),
    )
    .unwrap();
    assert_eq!(outcome.records[0].status, RuleStatus::Fixed);
    assert_eq!(
        system.read_file("/etc/sudoers.d/10-hardening").unwrap(),
        "Defaults log_input\n"
    );
    assert_eq!(
        system.file_mode("/etc/sudoers.d/10-hardening").unwrap(),
        0o440
    );
    // visudo was invoked against the temporary candidate, not the target.
    let visudo_calls: Vec<_> = system
        .commands_run()
        .into_iter()
        .filter(|argv| argv.first().map(|s| s.as_str()) == Some("visudo"))
        .collect();
    assert_eq!(visudo_calls.len(), 1);
    assert!(visudo_calls[0][2].contains("/validate/"));
}

#[test]
fn write_file_validates_after_install_and_restores_on_failure() {
    let mut system = MockSystem::new();
    system.add_file("/etc/ssh/sshd_config.d/00-hardening.conf", "# old\n");
    // sshd -t rejects the new combined configuration.
    system.add_command(
        &["sshd", "-t"],
        CommandOutput {
            exit_code: 1,
            stdout: String::new(),
            stderr: "sshd_config: bad option".to_string(),
        },
    );
    let _ = &mut system;

    let rule = Rule::from_toml_str(
        r#"
id = "ssh.hardening"
title = "SSH hardening"
description = "Deploys a hardened sshd drop-in."
severity = "high"

[[audit.checks]]
type = "file_contains"
path = "/etc/ssh/sshd_config.d/00-hardening.conf"
all = ["PermitRootLogin no"]

[[apply.actions]]
type = "write_file"
path = "/etc/ssh/sshd_config.d/00-hardening.conf"
content = "PermitRootLogin no\n"
mode = "0600"
validate = { command = ["sshd", "-t"], mode = "after" }
"#,
    )
    .unwrap();

    let outcome = apply(
        &system,
        &[rule],
        &base_profile(),
        &empty_config(),
        &opts(None, false),
    )
    .unwrap();
    assert_eq!(outcome.records[0].status, RuleStatus::Failed);
    assert!(outcome.records[0]
        .message
        .contains("restored previous file"));
    // The journal backup was put back.
    assert_eq!(
        system
            .read_file("/etc/ssh/sshd_config.d/00-hardening.conf")
            .unwrap(),
        "# old\n"
    );
}

#[test]
fn warned_command_failures_do_not_fail_the_rule() {
    let mut system = MockSystem::new();
    // freshclam exits non-zero when the database is already current.
    system.add_command(
        &["freshclam"],
        CommandOutput {
            exit_code: 1,
            stdout: String::new(),
            stderr: "daily.cvd is up to date".to_string(),
        },
    );

    let rule = Rule::from_toml_str(
        r#"
id = "clamav.daemon"
title = "ClamAV"
description = "Keeps signatures fresh."
severity = "medium"

[[audit.checks]]
type = "file_contains"
path = "/etc/clamav/freshclam-marker"
all = ["fresh"]

[[apply.actions]]
type = "command"
argv = ["freshclam"]
failure = "warn"

[[apply.actions]]
type = "write_file"
path = "/etc/clamav/freshclam-marker"
content = "fresh\n"
mode = "0644"
"#,
    )
    .unwrap();

    let outcome = apply(
        &system,
        &[rule],
        &base_profile(),
        &empty_config(),
        &opts(None, false),
    )
    .unwrap();
    assert_eq!(outcome.records[0].status, RuleStatus::Fixed);
    assert!(outcome.records[0]
        .warnings
        .iter()
        .any(|w| w.contains("exit code 1")));
}

#[test]
fn missing_binaries_fail_checks_not_the_whole_audit() {
    let system = MockSystem::new();
    let rule = Rule::from_toml_str(
        r#"
id = "fail2ban.jails"
title = "fail2ban"
description = "Installs fail2ban."
severity = "medium"

[[audit.checks]]
type = "service_active"
name = "fail2ban"
"#,
    )
    .unwrap();
    // systemctl is not programmed: the check fails, the audit completes.
    let outcome = audit(&system, &[rule], &base_profile(), &empty_config(), None).unwrap();
    assert_eq!(outcome.records[0].status, RuleStatus::Failed);
    assert!(outcome.records[0].checks[0]
        .detail
        .contains("not available"));
}

#[test]
fn apply_requires_root_for_root_rules() {
    let mut system = MockSystem::new();
    system.is_root_flag = false;
    let rules = vec![banner_rule()];
    let err = apply(
        &system,
        &rules,
        &base_profile(),
        &empty_config(),
        &opts(None, false),
    )
    .unwrap_err();
    assert!(matches!(err, EngineError::NotRoot), "{err}");

    // Audit degrades to a skip instead of failing.
    let outcome = audit(&system, &rules, &base_profile(), &empty_config(), None).unwrap();
    assert_eq!(outcome.records[0].status, RuleStatus::Skipped);
    assert!(outcome.records[0].message.contains("root"));
}

#[test]
fn selection_logic_maps_checkboxes_to_rule_ids() {
    let mut records = vec![
        RuleRecord::new(&banner_rule()),
        RuleRecord::new(&banner_rule()),
    ];
    records[0].id = "firewall.ufw".to_string();
    records[0].status = RuleStatus::Failed;
    records[1].id = "ssh.hardening".to_string();
    records[1].status = RuleStatus::Failed;

    // Empty selection applies nothing.
    assert!(selected_rule_ids(&records, &[]).unwrap().is_empty());
    // Indices address the non-compliant list in order.
    assert_eq!(
        selected_rule_ids(&records, &[1]).unwrap(),
        vec!["ssh.hardening".to_string()]
    );
    assert_eq!(
        selected_rule_ids(&records, &[0, 1, 0]).unwrap(),
        vec!["firewall.ufw".to_string(), "ssh.hardening".to_string()]
    );
    // Out of range is an error.
    assert!(matches!(
        selected_rule_ids(&records, &[2]).unwrap_err(),
        EngineError::InvalidSelection(2)
    ));

    // All-compliant audit -> no selectable rules at all.
    records[0].status = RuleStatus::Pass;
    records[1].status = RuleStatus::Pass;
    assert!(selected_rule_ids(&records, &[0]).is_err());
    assert!(selected_rule_ids(&records, &[]).unwrap().is_empty());
}

#[test]
fn only_filter_selects_rules_and_rejects_unknown_ids() {
    let system = MockSystem::new();
    let rules = vec![banner_rule()];

    let err = apply(
        &system,
        &rules,
        &base_profile(),
        &empty_config(),
        &opts(Some(vec!["nope.nothing".to_string()]), false),
    )
    .unwrap_err();
    assert!(matches!(err, EngineError::UnknownRule(_)), "{err}");

    // A rule excluded by the profile cannot be forced through --only.
    let mut profile = base_profile();
    profile.skip_rules = vec!["banner.legal".to_string()];
    let err = apply(
        &system,
        &rules,
        &profile,
        &empty_config(),
        &opts(Some(vec!["banner.legal".to_string()]), false),
    )
    .unwrap_err();
    assert!(err.to_string().contains("excluded by profile"), "{err}");
}

#[test]
fn swap_report_parses_proc_swaps() {
    let system = MockSystem::new();
    system.add_file(
        "/proc/swaps",
        "Filename\t\t\t\tType\t\tSize\tUsed\tPriority\n/dev/mapper/cryptswap\t\t partition\t2097144\t0\t-2\n",
    );
    let rule = Rule::from_toml_str(
        r#"
id = "swap.audit"
title = "Swap audit"
description = "Reports swap state."
severity = "low"
requires_root = false

[[audit.checks]]
type = "swap_report"
"#,
    )
    .unwrap();
    let outcome = audit(&system, &[rule], &base_profile(), &empty_config(), None).unwrap();
    let record = &outcome.records[0];
    assert_eq!(record.status, RuleStatus::Pass);
    assert!(record.checks[0].detail.contains("/dev/mapper/cryptswap"));
    assert!(record.checks[0].detail.contains("encryption detected"));
}

#[test]
fn package_and_service_checks_use_the_real_command_surface() {
    let mut system = MockSystem::new();
    system.add_command(
        &["dpkg-query", "-W", "-f=${Status}", "ufw"],
        CommandOutput::with_stdout(0, "install ok installed\n"),
    );
    system.add_command(
        &["systemctl", "is-active", "--quiet", "ufw"],
        CommandOutput::success(0),
    );
    system.add_command(
        &["systemctl", "is-enabled", "--quiet", "ufw"],
        CommandOutput::success(0),
    );

    let rule = Rule::from_toml_str(
        r#"
id = "firewall.ufw"
title = "Firewall"
description = "UFW perimeter."
severity = "high"

[[audit.checks]]
type = "package_installed"
name = "ufw"

[[audit.checks]]
type = "service_active"
name = "ufw"

[[audit.checks]]
type = "service_enabled"
name = "ufw"
"#,
    )
    .unwrap();
    let outcome = audit(&system, &[rule], &base_profile(), &empty_config(), None).unwrap();
    assert_eq!(outcome.records[0].status, RuleStatus::Pass);
}

#[test]
fn conditional_actions_respect_when_guards() {
    let system = MockSystem::new();
    let rule = Rule::from_toml_str(
        r#"
id = "firewall.ufw"
title = "Firewall"
description = "UFW perimeter."
severity = "high"

[params.firewall]
trusted_interface = ""

[[audit.checks]]
type = "file_contains"
path = "/etc/ufw/adarga-marker"
all = ["ok"]

[[apply.actions]]
type = "command"
argv = ["ufw", "allow", "in", "on", "docker0"]
when = "{{ firewall.trusted_interface != '' }}"

[[apply.actions]]
type = "write_file"
path = "/etc/ufw/adarga-marker"
content = "ok\n"
mode = "0644"
"#,
    )
    .unwrap();
    let rules = vec![rule];
    let outcome = apply(
        &system,
        &rules,
        &base_profile(),
        &empty_config(),
        &opts(None, false),
    )
    .unwrap();
    assert_eq!(outcome.records[0].status, RuleStatus::Fixed);
    // The guarded ufw command never ran (it is not programmed; running it
    // would have produced a hard failure).
    assert!(system.commands_run().is_empty());

    // With the interface configured the guard fires.
    let config: toml::Table =
        toml::from_str("[firewall]\ntrusted_interface = \"docker0\"\n").unwrap();
    let mut system = MockSystem::new();
    system.add_command(
        &["ufw", "allow", "in", "on", "docker0"],
        CommandOutput::success(0),
    );
    let outcome = apply(
        &system,
        &rules,
        &base_profile(),
        &config,
        &opts(None, false),
    )
    .unwrap();
    assert_eq!(outcome.records[0].status, RuleStatus::Fixed);
    assert!(system
        .commands_run()
        .iter()
        .any(|argv| argv == &vec!["ufw", "allow", "in", "on", "docker0"]));
}

#[test]
fn disable_service_if_present_skips_absent_units() {
    let system = MockSystem::new();
    let rule = Rule::from_toml_str(
        r#"
id = "services.disable_unused"
title = "Disable unused services"
description = "Turns off print/zeroconf services."
severity = "low"

[[audit.checks]]
type = "file_contains"
path = "/etc/adarga-marker"
all = ["done"]

[[apply.actions]]
type = "disable_service"
name = "cups"
if_present = true

[[apply.actions]]
type = "write_file"
path = "/etc/adarga-marker"
content = "done\n"
mode = "0644"
"#,
    )
    .unwrap();
    let outcome = apply(
        &system,
        &[rule],
        &base_profile(),
        &empty_config(),
        &opts(None, false),
    )
    .unwrap();
    assert_eq!(outcome.records[0].status, RuleStatus::Fixed);
    // The guarded ufw command never ran (it is not programmed; running it
    // would have produced a hard failure). No systemctl disable either —
    // only the harmless `systemctl cat` unit probe is allowed.
    assert!(system
        .commands_run()
        .iter()
        .all(|argv| argv.first().map(|s| s.as_str()) != Some("systemctl")
            || argv.get(1).map(|s| s.as_str()) == Some("cat")));
}

#[test]
fn per_rule_errors_do_not_abort_the_run() {
    // First rule's audit phase hits a render error (broken template);
    // second rule must still be processed and journalled.
    let system = MockSystem::new();
    let broken = Rule::from_toml_str(
        r#"
id = "broken.rule"
title = "Broken"
description = "References a missing parameter."
severity = "low"

[[audit.checks]]
type = "file_contains"
path = "{{ does_not_exist }}"
all = ["x"]
"#,
    )
    .unwrap();
    let rules = vec![broken, banner_rule()];
    let outcome = apply(
        &system,
        &rules,
        &base_profile(),
        &empty_config(),
        &opts(None, false),
    )
    .unwrap();
    assert_eq!(outcome.records[0].status, RuleStatus::Error);
    assert_eq!(outcome.records[1].status, RuleStatus::Fixed);
    // The journal still exists so a rollback is possible.
    let run_dir = journal::run_dir(STATE_ROOT, outcome.run_id.as_ref().unwrap());
    assert!(journal::load_manifest(&system, &run_dir).is_ok());
}
