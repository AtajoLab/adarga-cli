// SPDX-License-Identifier: Apache-2.0
//! Engine unit tests: all hermetic through `MockSystem`, no root needed.

use super::*;
use crate::config::ResolvedProfile;
use crate::journal;
use crate::rule::Rule;
use crate::system::RealSystem;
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
        ssh_access: None,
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

#[test]
fn command_each_runs_one_argv_per_element() {
    let mut system = MockSystem::new();
    for port in [22, 80, 443] {
        let port_string = format!("{port}/tcp");
        system.add_command(&["ufw", "allow", &port_string], CommandOutput::success(0));
    }
    // `ufw status` prints the full rule set once; every port appears.
    system.add_command(
        &["ufw", "status"],
        CommandOutput::with_stdout(0, "22/tcp ALLOW\n80/tcp ALLOW\n443/tcp ALLOW\n"),
    );
    let rule = Rule::from_toml_str(
        r#"
id = "firewall.ufw"
title = "Firewall"
description = "UFW perimeter."
severity = "high"

[params.firewall]
allowed_ports = [22, 80, 443]

[[audit.checks]]
type = "command_each"
list = "firewall.allowed_ports"
argv_template = ["ufw", "status"]
expect = { type = "output_contains", patterns = ["{{ item }}/tcp"] }

[[apply.actions]]
type = "command_each"
list = "firewall.allowed_ports"
argv_template = ["ufw", "allow", "{{ item }}/tcp"]
"#,
    )
    .unwrap();
    let outcome = audit(
        &system,
        std::slice::from_ref(&rule),
        &base_profile(),
        &empty_config(),
        None,
    )
    .unwrap();
    assert_eq!(outcome.records[0].status, RuleStatus::Pass);

    // Apply needs the rule to be non-compliant first; add a file marker the
    // audit requires and the apply writes.
    let rule = Rule::from_toml_str(
        r#"
id = "firewall.ufw"
title = "Firewall"
description = "UFW perimeter."
severity = "high"

[params.firewall]
allowed_ports = [22, 80, 443]

[[audit.checks]]
type = "file_contains"
path = "/etc/ufw/adarga-marker"
all = ["ok"]

[[audit.checks]]
type = "command_each"
list = "firewall.allowed_ports"
argv_template = ["ufw", "status"]
expect = { type = "output_contains", patterns = ["{{ item }}/tcp"] }

[[apply.actions]]
type = "command_each"
list = "firewall.allowed_ports"
argv_template = ["ufw", "allow", "{{ item }}/tcp"]

[[apply.actions]]
type = "write_file"
path = "/etc/ufw/adarga-marker"
content = "ok\n"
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
    assert_eq!(
        outcome.records[0].status,
        RuleStatus::Fixed,
        "{}",
        outcome.records[0].message
    );
    // One clean argv per port, no shell in sight.
    let ufw_allows: Vec<_> = system
        .commands_run()
        .into_iter()
        .filter(|argv| argv.get(1).map(|s| s.as_str()) == Some("allow"))
        .collect();
    assert_eq!(ufw_allows.len(), 3);
    assert!(ufw_allows
        .iter()
        .all(|argv| argv.first() == Some(&"ufw".to_string())));
}

#[test]
fn command_each_fails_when_any_invocation_fails() {
    let mut system = MockSystem::new();
    system.add_command(&["ufw", "allow", "22/tcp"], CommandOutput::success(0));
    system.add_command(
        &["ufw", "allow", "80/tcp"],
        CommandOutput {
            exit_code: 1,
            stdout: String::new(),
            stderr: "bad rule".to_string(),
        },
    );
    let rule = Rule::from_toml_str(
        r#"
id = "firewall.ufw"
title = "Firewall"
description = "UFW perimeter."
severity = "high"

[params.firewall]
allowed_ports = [22, 80]

[[audit.checks]]
type = "file_contains"
path = "/etc/ufw/adarga-marker"
all = ["missing"]

[[apply.actions]]
type = "command_each"
list = "firewall.allowed_ports"
argv_template = ["ufw", "allow", "{{ item }}/tcp"]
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
    assert!(outcome.records[0].message.contains("80/tcp"));
}

#[test]
fn meta_only_snapshot_of_protected_file_stores_no_content() {
    // chmod/chown on /etc/shadow: the journal must never contain its
    // content, only metadata.
    let system = MockSystem::new();
    system.add_file_mode(
        "/etc/shadow",
        "root:$6$SOMEHASH$:20000:0:99999:7:::\n",
        0o640,
    );
    let rule = Rule::from_toml_str(
        r#"
id = "permissions.shadow"
title = "Shadow mode"
description = "Enforces 0600 on /etc/shadow."
severity = "medium"

[[audit.checks]]
type = "file_mode"
path = "/etc/shadow"
mode = "0600"

[[apply.actions]]
type = "file_mode"
path = "/etc/shadow"
mode = "0600"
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

    // Persist the journal exactly as the CLI does.
    let run_id = outcome.run_id.clone().unwrap();
    let dir = journal::run_dir(STATE_ROOT, &run_id);
    let record = RunRecord {
        run_id,
        started_at: String::new(),
        finished_at: String::new(),
        profile: "base".to_string(),
        dry_run: false,
        rolled_back: false,
        rules: outcome.records.clone(),
    };
    journal::save_manifest(&system, &dir, &record).unwrap();
    let persisted = journal::load_manifest(&system, &dir).unwrap();
    let backup = &persisted.rules[0].files[0];
    assert!(
        backup.content.is_none(),
        "shadow content leaked: {:?}",
        backup.content
    );
    assert!(backup.content_protected, "shadow must be marked protected");
    assert_eq!(backup.mode, Some(0o640), "metadata must be recorded");

    // Rollback restores the metadata (mode back to 0640) without content.
    let results = journal::rollback(&system, &persisted).unwrap();
    assert_eq!(system.file_mode("/etc/shadow").unwrap(), 0o640);
    assert!(
        results[0].2.iter().any(|n| n.contains("protected path")),
        "notes: {:?}",
        results[0].2
    );
}

#[test]
fn json_report_contains_no_file_contents() {
    let system = MockSystem::new();
    system.add_file("/etc/issue", "old banner with content\n");
    let rules = vec![banner_rule()];
    let outcome = apply(
        &system,
        &rules,
        &base_profile(),
        &empty_config(),
        &opts(None, false),
    )
    .unwrap();
    let run = RunRecord {
        run_id: outcome.run_id.clone().unwrap_or_default(),
        started_at: String::new(),
        finished_at: String::new(),
        profile: "base".to_string(),
        dry_run: false,
        rolled_back: false,
        rules: outcome.records.clone(),
    };
    let json = crate::report::render_json(&run).unwrap();
    assert!(
        !json.contains("old banner with content"),
        "JSON report leaked file contents: {json}"
    );
    assert!(json.contains("/etc/issue"), "path must be kept");
    assert!(json.contains("\"mode\""), "mode must be kept");
}

#[test]
fn rollback_replays_reload_and_marks_packages_partial() {
    // A rule with reload + package install: rollback restores the file,
    // replays the reload (C2) and reports PartiallyReverted because the
    // package stays installed.
    let mut system = MockSystem::new();
    system.add_file("/etc/ssh/sshd_config.d/00-hardening.conf", "# old\n");
    system.add_command(
        &["apt-get", "install", "-y", "openssh-server"],
        CommandOutput::success(0),
    );
    system.add_command(&["systemctl", "reload", "ssh"], CommandOutput::success(0));

    let rule = Rule::from_toml_str(
        r#"
id = "ssh.hardening"
title = "SSH hardening"
description = "Drop-in."
severity = "high"

[[audit.checks]]
type = "file_contains"
path = "/etc/ssh/sshd_config.d/00-hardening.conf"
all = ["PermitRootLogin no"]

[[apply.actions]]
type = "install_packages"
names = ["openssh-server"]

[[apply.actions]]
type = "write_file"
path = "/etc/ssh/sshd_config.d/00-hardening.conf"
content = "PermitRootLogin no\n"
mode = "0600"

[[apply.actions]]
type = "reload_service"
name = "ssh"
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
    let record = RunRecord {
        run_id: outcome.run_id.unwrap_or_default(),
        started_at: String::new(),
        finished_at: String::new(),
        profile: "base".to_string(),
        dry_run: false,
        rolled_back: false,
        rules: outcome.records.clone(),
    };
    let results = journal::rollback(&system, &record).unwrap();
    let (id, outcome, notes) = &results[0];
    assert_eq!(id, "ssh.hardening");
    assert_eq!(*outcome, journal::RollbackOutcome::PartiallyReverted);
    assert!(notes.iter().any(|n| n.contains("restored /etc/ssh")));
    // C2: the reload was replayed after restoring the file.
    assert!(
        notes.iter().any(|n| n.contains("reloaded service ssh")),
        "notes: {notes:?}"
    );
    assert!(
        system
            .commands_run()
            .iter()
            .any(|argv| argv == &vec!["systemctl", "reload", "ssh"]),
        "reload must be replayed"
    );
    assert!(notes.iter().any(|n| n.contains("packages installed")));
    assert_eq!(
        system
            .read_file("/etc/ssh/sshd_config.d/00-hardening.conf")
            .unwrap(),
        "# old\n"
    );
}

#[test]
fn rollback_is_idempotent_via_manifest_marker() {
    let (system, run, dir) = sample_record();
    system.add_file_mode("/etc/issue", "new banner\n", 0o600);
    journal::save_manifest(&system, &dir, &run).unwrap();

    assert!(!journal::is_rolled_back(&run));
    let results = journal::rollback(&system, &run).unwrap();
    assert_eq!(results[0].1, journal::RollbackOutcome::Reverted);
    journal::mark_rolled_back(&system, &dir, &run).unwrap();

    let reloaded = journal::load_manifest(&system, &dir).unwrap();
    assert!(journal::is_rolled_back(&reloaded));
    // A second rollback is refused by the CLI layer using this flag.
}

fn sample_record() -> (MockSystem, RunRecord, String) {
    let system = MockSystem::new();
    let run = RunRecord {
        run_id: "r1".to_string(),
        started_at: "2026-02-14T10:00:00Z".to_string(),
        finished_at: "2026-02-14T10:01:00Z".to_string(),
        profile: "base".to_string(),
        dry_run: false,
        rolled_back: false,
        rules: vec![RuleRecord {
            id: "banner.legal".to_string(),
            title: "Banner".to_string(),
            severity: "low".to_string(),
            refs: Default::default(),
            status: RuleStatus::Fixed,
            message: "applied".to_string(),
            checks: Vec::new(),
            post_checks: Vec::new(),
            files: vec![crate::journal::FileBackup {
                path: "/etc/issue".to_string(),
                existed: true,
                content: Some("old banner\n".to_string()),
                checksum: None,
                content_protected: false,
                mode: Some(0o644),
                owner: Some("root".to_string()),
                group: Some("root".to_string()),
            }],
            services: vec![crate::journal::ServiceOp {
                name: "ssh".to_string(),
                op: "reload".to_string(),
                was_enabled: None,
            }],
            commands: Vec::new(),
            warnings: Vec::new(),
            rollback_supported: true,
        }],
    };
    let dir = "/var/lib/adarga/runs/r1".to_string();
    (system, run, dir)
}

#[test]
fn journal_manifest_permissions_are_restricted() {
    // Real filesystem: the run dir must be 0700 and the manifest 0600.
    let root = std::env::temp_dir().join(format!(
        "adarga-journal-{}-{}",
        std::process::id(),
        time::OffsetDateTime::now_utc().unix_timestamp_nanos()
    ));
    std::fs::create_dir_all(&root).unwrap();
    let system = RealSystem::with_root(&root);
    let (mock, run, _dir) = sample_record();
    let _ = mock;
    let dir = journal::run_dir("/var/lib/adarga", &run.run_id);
    journal::save_manifest(&system, &dir, &run).unwrap();
    let manifest = format!("{dir}/manifest.json");
    let mode = system.file_mode(&manifest).unwrap();
    assert_eq!(mode & 0o777, 0o600, "manifest mode {:o}", mode);
    let dir_mode = system
        .file_mode(&journal::run_dir("/var/lib/adarga", &run.run_id))
        .unwrap_or_else(|_| {
            // file_mode on a directory: metadata works the same way.
            system.file_mode(&dir).unwrap()
        });
    assert_eq!(dir_mode & 0o777, 0o700, "run dir mode {:o}", dir_mode);
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn restore_last_backup_is_atomic_with_mode_and_owner() {
    // Failed after-validation restores the previous file through
    // write_file_meta: the restored file carries its snapshot mode and
    // owner, and a mid-restore failure cannot truncate it.
    let mut system = MockSystem::new();
    system.add_file_mode("/etc/ssh/sshd_config.d/00-hardening.conf", "# old\n", 0o600);
    system.add_command(&["sshd", "-t", "-f"], CommandOutput::success(0));
    // Effective-config validation fails after install -> restore fires.
    system.add_command(
        &["sshd", "-t"],
        CommandOutput {
            exit_code: 1,
            stdout: String::new(),
            stderr: "combined config bad".to_string(),
        },
    );

    let rule = Rule::from_toml_str(
        r#"
id = "ssh.hardening"
title = "SSH hardening"
description = "Drop-in."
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
validate = [
    { command = ["sshd", "-t", "-f", "{path}"], mode = "before" },
    { command = ["sshd", "-t"], mode = "after" },
]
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
    // The snapshot (mode 0600, root:root) was restored atomically.
    let restored = system
        .read_file("/etc/ssh/sshd_config.d/00-hardening.conf")
        .unwrap();
    assert_eq!(restored, "# old\n");
    assert_eq!(
        system
            .file_mode("/etc/ssh/sshd_config.d/00-hardening.conf")
            .unwrap(),
        0o600
    );
    let owner = system
        .file_owner("/etc/ssh/sshd_config.d/00-hardening.conf")
        .unwrap();
    assert_eq!(owner.user_name.as_deref(), Some("root"));
    assert_eq!(owner.group_name.as_deref(), Some("root"));
}

#[test]
fn rollback_restore_is_atomic_with_mode_and_owner() {
    // The journal rollback path (journal.rs) restores through
    // write_file_meta; the restored file keeps its snapshot mode and
    // owner (checked through the MockSystem recording of write_file_meta:
    // after rollback the file has exactly the pre-run metadata).
    let system = MockSystem::new();
    system.add_file_mode("/etc/banner.conf", "old banner\n", 0o640);
    let rule = Rule::from_toml_str(
        r#"
id = "banner.legal"
title = "Banner"
description = "Banner file."
severity = "low"

[[audit.checks]]
type = "file_contains"
path = "/etc/banner.conf"
all = ["new banner"]

[[apply.actions]]
type = "write_file"
path = "/etc/banner.conf"
content = "new banner\n"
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
    let record = RunRecord {
        run_id: outcome.run_id.unwrap_or_default(),
        started_at: String::new(),
        finished_at: String::new(),
        profile: "base".to_string(),
        dry_run: false,
        rolled_back: false,
        rules: outcome.records.clone(),
    };
    journal::rollback(&system, &record).unwrap();
    // Content AND metadata restored to the pre-run state.
    assert_eq!(
        system.read_file("/etc/banner.conf").unwrap(),
        "old banner\n"
    );
    assert_eq!(system.file_mode("/etc/banner.conf").unwrap(), 0o640);
    let owner = system.file_owner("/etc/banner.conf").unwrap();
    assert_eq!(owner.user_name.as_deref(), Some("root"));
}

#[test]
fn audit_with_progress_reports_phase_and_done_events() {
    let system = MockSystem::new();
    let rules = vec![banner_rule()];

    let events = std::cell::RefCell::new(Vec::new());
    let outcome = audit_with_progress(
        &system,
        &rules,
        &base_profile(),
        &empty_config(),
        None,
        Some(&|event| events.borrow_mut().push(event)),
    )
    .unwrap();
    let events = events.into_inner();

    assert!(!outcome.all_passed());
    assert_eq!(
        events,
        vec![
            ProgressEvent::PhaseStart {
                rule_id: "banner.legal".to_string(),
                index: 0,
                total: 1,
                phase: Phase::Audit,
            },
            ProgressEvent::RuleDone {
                rule_id: "banner.legal".to_string(),
                status: RuleStatus::Failed,
            },
        ]
    );
}

#[test]
fn apply_with_progress_reports_audit_act_verify_phases() {
    let system = MockSystem::new();
    system.add_file_mode("/etc/issue", "Welcome to the server.\n", 0o644);
    let rules = vec![banner_rule()];

    let events = std::cell::RefCell::new(Vec::new());
    let outcome = apply_with_progress(
        &system,
        &rules,
        &base_profile(),
        &empty_config(),
        &opts(None, false),
        Some(&|event| events.borrow_mut().push(event)),
    )
    .unwrap();
    let events = events.into_inner();

    assert_eq!(outcome.records[0].status, RuleStatus::Fixed);
    assert_eq!(
        events,
        vec![
            ProgressEvent::PhaseStart {
                rule_id: "banner.legal".to_string(),
                index: 0,
                total: 1,
                phase: Phase::Audit,
            },
            ProgressEvent::PhaseStart {
                rule_id: "banner.legal".to_string(),
                index: 0,
                total: 1,
                phase: Phase::Act,
            },
            ProgressEvent::PhaseStart {
                rule_id: "banner.legal".to_string(),
                index: 0,
                total: 1,
                phase: Phase::Verify,
            },
            ProgressEvent::RuleDone {
                rule_id: "banner.legal".to_string(),
                status: RuleStatus::Fixed,
            },
        ]
    );
}

#[test]
fn apply_with_progress_reports_compliant_rule_without_act_phase() {
    // An already-compliant rule finishes in the audit phase.
    let system = MockSystem::new();
    system.add_file("/etc/issue", "Authorized uses only. Hello.\n");
    let rules = vec![banner_rule()];

    let events = std::cell::RefCell::new(Vec::new());
    apply_with_progress(
        &system,
        &rules,
        &base_profile(),
        &empty_config(),
        &opts(None, false),
        Some(&|event| events.borrow_mut().push(event)),
    )
    .unwrap();
    let events = events.into_inner();

    assert_eq!(events.len(), 2);
    assert!(
        matches!(
            &events[0],
            ProgressEvent::PhaseStart {
                phase: Phase::Audit,
                ..
            }
        ),
        "unexpected first event: {:?}",
        events[0]
    );
    assert_eq!(
        events[1],
        ProgressEvent::RuleDone {
            rule_id: "banner.legal".to_string(),
            status: RuleStatus::Pass,
        }
    );
}

#[test]
fn progress_callback_panics_do_not_abort_the_run() {
    // A panicking UI callback must never leave applied changes without a
    // journal: the engine contains the unwind and keeps processing.
    let system = MockSystem::new();
    system.add_file_mode("/etc/issue", "Welcome to the server.\n", 0o644);
    let rules = vec![banner_rule()];

    let outcome = apply_with_progress(
        &system,
        &rules,
        &base_profile(),
        &empty_config(),
        &opts(None, false),
        Some(&|_event| panic!("UI layer exploded")),
    )
    .unwrap();

    // The run completed and was journalled despite the panicking callback.
    assert_eq!(outcome.records[0].status, RuleStatus::Fixed);
    let run_id = outcome.run_id.expect("run journalled");
    let run_dir = journal::run_dir(STATE_ROOT, &run_id);
    let record = journal::load_manifest(&system, &run_dir).unwrap();
    assert_eq!(record.rules[0].status, RuleStatus::Fixed);
}

// ---------------------------------------------------------------------------
// UFW default policy check (diagnosed false negative)
// ---------------------------------------------------------------------------

fn ufw_rule() -> Rule {
    Rule::from_toml_str(
        r#"
id = "firewall.ufw"
title = "Perimeter firewall (UFW)"
description = "UFW defaults."
severity = "high"

[[audit.checks]]
type = "ufw_status"
incoming = "deny"
outgoing = "allow"
"#,
    )
    .unwrap()
}

fn audit_ufw(stdout: &str) -> crate::journal::RuleRecord {
    let mut system = MockSystem::new();
    system.add_command(
        &["ufw", "status", "verbose"],
        CommandOutput::with_stdout(0, stdout),
    );
    let outcome = audit(
        &system,
        &[ufw_rule()],
        &base_profile(),
        &empty_config(),
        None,
    )
    .unwrap();
    outcome.records[0].clone()
}

#[test]
fn ufw_status_accepts_active_defaults_with_optional_routed_suffix() {
    for stdout in [
        "Status: active\nDefault: deny (incoming), allow (outgoing), deny (routed)\n",
        "Status: active\nDefault: deny (incoming), allow (outgoing), disabled (routed)\n",
        // Older output without the routed suffix, and extra spacing.
        "Status: active\nDefault: deny (incoming), allow (outgoing)\n",
        "Status:   active  \n   Default:   deny  (incoming) ,  allow (outgoing),   disabled (routed)  \n",
    ] {
        let record = audit_ufw(stdout);
        assert_eq!(
            record.status,
            RuleStatus::Pass,
            "output should pass: {stdout:?} -> {}",
            record.message
        );
        assert!(record.checks[0].detail.contains("Status: active"), "{stdout:?}");
    }
}

#[test]
fn ufw_status_rejects_inactive_swapped_and_unknown_output() {
    let cases: [(&str, &str); 6] = [
        (
            "Status: inactive\nDefault: deny (incoming), allow (outgoing)\n",
            "firewall is inactive",
        ),
        (
            "Status: active\nDefault: allow (incoming), deny (outgoing)\n",
            "expected `deny` (incoming), found `allow` (incoming)",
        ),
        (
            // The right wording in another line must never satisfy it.
            "Status: active\nDefault: allow (incoming), deny (outgoing)\nNote: Default: deny (incoming), allow (outgoing)\n",
            "expected `deny` (incoming)",
        ),
        ("Status: active\n", "no `Default:` line"),
        ("Status: active\nDefault: deny (incoming), allow (outgoing)\nDefault: deny (incoming), allow (outgoing)\n", "multiple `Default:` lines"),
        ("something unknown\n", "no `Status:` line"),
    ];
    for (stdout, expected) in cases {
        let record = audit_ufw(stdout);
        assert_eq!(record.status, RuleStatus::Failed, "{stdout:?}");
        let message = &record.message;
        assert!(
            message.contains(expected),
            "expected `{expected}` in `{message}` for {stdout:?}"
        );
    }
}

#[test]
fn ufw_status_fails_on_nonzero_exit_or_missing_binary() {
    let mut system = MockSystem::new();
    system.add_command(
        &["ufw", "status", "verbose"],
        CommandOutput {
            exit_code: 1,
            stdout: "Status: active\nDefault: deny (incoming), allow (outgoing)\n".to_string(),
            stderr: "ERROR: You need to be root to run this script".to_string(),
        },
    );
    let outcome = audit(
        &system,
        &[ufw_rule()],
        &base_profile(),
        &empty_config(),
        None,
    )
    .unwrap();
    assert_eq!(outcome.records[0].status, RuleStatus::Failed);
    assert!(outcome.records[0]
        .message
        .contains("`ufw status verbose` failed (exit 1: ERROR: You need to be root"));
    // The command output is recorded as evidence.
    assert_eq!(outcome.records[0].commands[0].exit_code, 1);

    // No programmed command: ufw is not available on the host.
    let empty = MockSystem::new();
    let outcome = audit(
        &empty,
        &[ufw_rule()],
        &base_profile(),
        &empty_config(),
        None,
    )
    .unwrap();
    assert_eq!(outcome.records[0].status, RuleStatus::Failed);
    assert!(outcome.records[0]
        .message
        .contains("`ufw` is not available"));
}

// ---------------------------------------------------------------------------
// Sudo policy validation: visudo-rs incompatibility, invalid syntax and the
// classic visudo acceptance path.
// ---------------------------------------------------------------------------

fn sudo_policy_rule() -> Rule {
    Rule::from_toml_str(
        r##"
id = "sudo.policy"
title = "sudo policy hardening"
description = "Hardens sudo defaults."
severity = "high"

[[audit.checks]]
type = "file_contains"
path = "/etc/sudoers.d/10-hardening"
all = [
    "Defaults env_reset",
    "Defaults use_pty",
    "Defaults log_input",
    "Defaults log_output",
    "Defaults iolog_dir=/var/log/sudo-io",
    "Defaults timestamp_timeout=15",
]

[[audit.checks]]
type = "file_mode"
path = "/etc/sudoers.d/10-hardening"
mode = "0440"

[[apply.actions]]
type = "write_file"
path = "/etc/sudoers.d/10-hardening"
mode = "0440"
validate = { command = ["visudo", "-cf", "{path}"], mode = "before" }
content = """# Managed by adarga (rule sudo.policy)
Defaults env_reset
Defaults secure_path="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/snap/bin"
Defaults use_pty
Defaults log_input
Defaults log_output
Defaults iolog_dir=/var/log/sudo-io
Defaults timestamp_timeout=15
"""
"##,
    )
    .unwrap()
}

fn sudo_system(visudo_output: CommandOutput) -> MockSystem {
    let mut system = MockSystem::new();
    system.add_file_mode("/etc/sudoers.d/10-hardening", "# original policy\n", 0o440);
    system.add_command_prefix(&["visudo", "-cf"], visudo_output);
    system
}

#[test]
fn sudo_visudo_rs_incompatibility_fails_explicitly_and_installs_nothing() {
    let mut system = sudo_system(CommandOutput {
        exit_code: 1,
        stdout: String::new(),
        stderr: "syntax error: unknown setting: 'log_input'\nunknown setting: 'log_output'"
            .to_string(),
    });
    // Also program a validator for the classic implementation name: adarga
    // must NEVER switch validators to dodge the policy.
    system.add_command(
        &["/usr/sbin/visudo.ws", "-cf"],
        CommandOutput::with_stdout(0, "parsed OK\n"),
    );
    let outcome = apply(
        &system,
        &[sudo_policy_rule()],
        &base_profile(),
        &empty_config(),
        &opts(None, false),
    )
    .unwrap();
    let record = &outcome.records[0];
    assert_eq!(record.status, RuleStatus::Failed);
    assert!(
        record.message.contains("validation incompatible"),
        "{}",
        record.message
    );
    assert!(record.message.contains("visudo-rs"), "{}", record.message);
    assert!(record.message.contains("log_input"), "{}", record.message);
    assert!(record.message.contains("log_output"), "{}", record.message);
    assert!(
        record.message.contains("NOT installed"),
        "{}",
        record.message
    );
    assert!(
        record.message.contains("full policy was kept"),
        "{}",
        record.message
    );
    // The original file is untouched and no weakened candidate was written.
    assert_eq!(
        system.read_file("/etc/sudoers.d/10-hardening").unwrap(),
        "# original policy\n"
    );
    assert!(system
        .files
        .borrow()
        .keys()
        .all(|path| !path.contains("/validate/")));
    // Only the configured validator ran; no alternative was substituted.
    let validators: Vec<_> = system
        .commands_run()
        .into_iter()
        .filter(|argv| argv.first().map(String::as_str) == Some("visudo"))
        .collect();
    assert_eq!(validators.len(), 1);
    assert!(validators[0][2].contains("/validate/"));
}

#[test]
fn sudo_invalid_syntax_reports_failure_and_keeps_file() {
    let system = sudo_system(CommandOutput {
        exit_code: 1,
        stdout: String::new(),
        stderr: "syntax error: unmatched ')' at line 4\x1b[2J".to_string(),
    });
    let outcome = apply(
        &system,
        &[sudo_policy_rule()],
        &base_profile(),
        &empty_config(),
        &opts(None, false),
    )
    .unwrap();
    let record = &outcome.records[0];
    assert_eq!(record.status, RuleStatus::Failed);
    assert!(record.message.contains("validation failed (exit 1)"));
    assert!(record.message.contains("unmatched ')'"));
    // Control characters from validator output are stripped.
    assert!(!record.message.contains('\u{1b}'));
    assert_eq!(
        system.read_file("/etc/sudoers.d/10-hardening").unwrap(),
        "# original policy\n"
    );
    assert!(system
        .files
        .borrow()
        .keys()
        .all(|path| !path.contains("/validate/")));
}

#[test]
fn sudo_classic_visudo_acceptance_installs_full_policy() {
    let system = sudo_system(CommandOutput::with_stdout(0, "parsed OK\n"));
    let outcome = apply(
        &system,
        &[sudo_policy_rule()],
        &base_profile(),
        &empty_config(),
        &opts(None, false),
    )
    .unwrap();
    let record = &outcome.records[0];
    assert_eq!(record.status, RuleStatus::Fixed, "{}", record.message);
    let installed = system.read_file("/etc/sudoers.d/10-hardening").unwrap();
    for directive in [
        "Defaults env_reset",
        "Defaults use_pty",
        "Defaults log_input",
        "Defaults log_output",
        "Defaults iolog_dir=/var/log/sudo-io",
        "Defaults timestamp_timeout=15",
    ] {
        assert!(installed.contains(directive), "missing {directive}");
    }
    assert_eq!(
        system.file_mode("/etc/sudoers.d/10-hardening").unwrap(),
        0o440
    );
    // Validation ran against the temporary candidate and the temp file was
    // removed.
    let validate_calls: Vec<_> = system
        .commands_run()
        .into_iter()
        .filter(|argv| argv.first().map(String::as_str) == Some("visudo"))
        .collect();
    assert_eq!(validate_calls.len(), 1);
    assert!(validate_calls[0][2].contains("/validate/"));
    assert!(system
        .files
        .borrow()
        .keys()
        .all(|path| !path.contains("/validate/")));
}

// ---------------------------------------------------------------------------
// ClamAV: package/service state separate from the freshclam outcome
// ---------------------------------------------------------------------------

fn clamav_rule() -> Rule {
    Rule::from_toml_str(
        r#"
id = "clamav.daemon"
title = "Antimalware (ClamAV daemon)"
description = "ClamAV daemon."
severity = "medium"

[[audit.checks]]
type = "package_installed"
name = "clamav-daemon"

[[audit.checks]]
type = "service_active"
name = "clamav-daemon"

[[apply.actions]]
type = "install_packages"
names = ["clamav", "clamav-daemon"]

[[apply.actions]]
type = "command"
argv = ["freshclam"]
failure = "warn"
unless_service_active = "clamav-freshclam"
warning = "freshclam reported an error; ClamAV signature freshness was NOT verified by this run (this warning does not show whether signatures are up to date or stale)"
skipped_warning = "freshclam was not run because the clamav-freshclam updater service is active; ClamAV signature freshness was NOT verified by this run"

[[apply.actions]]
type = "enable_service"
name = "clamav-daemon"
"#,
    )
    .unwrap()
}

fn clamav_system(freshclam: CommandOutput) -> MockSystem {
    let mut system = MockSystem::new();
    // Package installed throughout.
    system.add_command(
        &["dpkg-query", "-W", "-f=${Status}", "clamav-daemon"],
        CommandOutput::with_stdout(0, "install ok installed\n"),
    );
    // Service inactive during audit, active during verification.
    system.add_command_sequence(
        &["systemctl", "is-active", "--quiet", "clamav-daemon"],
        vec![
            CommandOutput {
                exit_code: 3,
                stdout: String::new(),
                stderr: "inactive".to_string(),
            },
            CommandOutput::with_stdout(0, ""),
        ],
    );
    system.add_command(
        &["systemctl", "is-enabled", "--quiet", "clamav-daemon"],
        CommandOutput::with_stdout(1, ""),
    );
    system.add_command(
        &["apt-get", "install", "-y", "clamav", "clamav-daemon"],
        CommandOutput::with_stdout(0, "ok"),
    );
    system.add_command(
        &["systemctl", "enable", "--now", "clamav-daemon"],
        CommandOutput::with_stdout(0, ""),
    );
    // The clamav-freshclam updater is not active unless a test says so.
    system.add_command(
        &["systemctl", "is-active", "--quiet", "clamav-freshclam"],
        CommandOutput::with_stdout(3, ""),
    );
    system.add_command(&["freshclam"], freshclam);
    system
}

#[test]
fn clamav_successful_signature_update_has_no_warning() {
    let system = clamav_system(CommandOutput::with_stdout(
        0,
        "daily.cvd downloaded and validated\n",
    ));
    let outcome = apply(
        &system,
        &[clamav_rule()],
        &base_profile(),
        &empty_config(),
        &opts(None, false),
    )
    .unwrap();
    let record = &outcome.records[0];
    assert_eq!(record.status, RuleStatus::Fixed, "{}", record.message);
    assert!(record.warnings.is_empty(), "{:?}", record.warnings);
    assert!(record.post_checks.iter().all(|c| c.passed));
    assert!(record
        .commands
        .iter()
        .any(|c| c.argv == "freshclam" && c.exit_code == 0));
}

#[test]
fn clamav_freshclam_warning_states_signatures_are_not_verified() {
    let system = clamav_system(CommandOutput {
        exit_code: 2,
        stdout: String::new(),
        stderr:
            "ERROR: Problem with internal logger (UpdateLogFile = /var/log/clamav/freshclam.log)\n"
                .to_string(),
    });
    let outcome = apply(
        &system,
        &[clamav_rule()],
        &base_profile(),
        &empty_config(),
        &opts(None, false),
    )
    .unwrap();
    let record = &outcome.records[0];
    // Package and service are verified; the freshclam failure is a warning.
    assert_eq!(record.status, RuleStatus::Fixed, "{}", record.message);
    assert_eq!(record.warnings.len(), 1, "{:?}", record.warnings);
    let warning = &record.warnings[0];
    assert!(
        warning.contains("signature freshness was NOT verified"),
        "{warning}"
    );
    assert!(warning.contains("exit code 2"), "{warning}");
    assert!(
        warning.contains("Problem with internal logger"),
        "{warning}"
    );
    // Does not claim the signatures are current or stale, nor invent a cause.
    let lower = warning.to_lowercase();
    for forbidden in [
        "signatures are stale",
        "signatures were updated",
        "download failed",
        "log directory is blocked",
    ] {
        assert!(!lower.contains(forbidden), "{warning}");
    }
    // The freshclam command evidence is recorded separately.
    let freshclam = record
        .commands
        .iter()
        .find(|c| c.argv == "freshclam")
        .expect("freshclam evidence");
    assert_eq!(freshclam.exit_code, 2);
    assert!(freshclam
        .stderr_excerpt
        .contains("Problem with internal logger"));
}

#[test]
fn clamav_active_updater_skips_freshclam_with_an_explicit_warning() {
    let mut system = clamav_system(CommandOutput::with_stdout(0, "should not run\n"));
    system.add_command(
        &["systemctl", "is-active", "--quiet", "clamav-freshclam"],
        CommandOutput::with_stdout(0, ""),
    );
    let outcome = apply(
        &system,
        &[clamav_rule()],
        &base_profile(),
        &empty_config(),
        &opts(None, false),
    )
    .unwrap();
    let record = &outcome.records[0];
    assert_eq!(record.status, RuleStatus::Fixed, "{}", record.message);
    assert!(
        !system
            .commands_run()
            .iter()
            .any(|argv| argv == &vec!["freshclam".to_string()]),
        "freshclam must not run while the updater service is active"
    );
    let warning = record.warnings.join("\n");
    assert!(warning.contains("freshclam was not run"), "{warning}");
    assert!(warning.contains("NOT verified"), "{warning}");
    assert!(warning.contains("clamav-freshclam"), "{warning}");
    // The updater probe is recorded as evidence; nothing restarts services.
    assert!(record
        .commands
        .iter()
        .any(|c| c.argv == "systemctl is-active --quiet clamav-freshclam"));
    assert!(!system
        .commands_run()
        .iter()
        .any(|argv| argv.first().map(String::as_str) == Some("systemctl")
            && argv.get(1).map(String::as_str) == Some("restart")));

    // Audit also skips launching freshclam (audit never runs commands
    // anyway) and reports the skipped warning only on apply; the audit of
    // package/service stays clean when the service is active.
    let mut audit_system = MockSystem::new();
    audit_system.add_command(
        &["dpkg-query", "-W", "-f=${Status}", "clamav-daemon"],
        CommandOutput::with_stdout(0, "install ok installed\n"),
    );
    audit_system.add_command(
        &["systemctl", "is-active", "--quiet", "clamav-daemon"],
        CommandOutput::with_stdout(0, ""),
    );
    let outcome = audit(
        &audit_system,
        &[clamav_rule()],
        &base_profile(),
        &empty_config(),
        None,
    )
    .unwrap();
    assert_eq!(outcome.records[0].status, RuleStatus::Pass);
}

#[test]
fn clamav_service_failure_is_fail_with_sanitized_stderr() {
    let mut system = clamav_system(CommandOutput::with_stdout(0, ""));
    network_failure(&mut system);
    let outcome = apply(
        &system,
        &[clamav_rule()],
        &base_profile(),
        &empty_config(),
        &opts(None, false),
    )
    .unwrap();
    let record = &outcome.records[0];
    assert_eq!(record.status, RuleStatus::Failed);
    assert!(
        record.message.contains("systemctl failed (exit 1)"),
        "{}",
        record.message
    );
    assert!(
        record.message.contains("Failed to enable unit"),
        "{}",
        record.message
    );
    assert!(!record.message.contains('\u{1b}'));
    // The service finding is reported as a failed verification check too.
    assert!(record
        .post_checks
        .iter()
        .any(|c| !c.passed && c.detail.contains("unit not found (systemctl exit 4)")));
}

fn network_failure(system: &mut MockSystem) {
    // Service never becomes active and enabling it fails with control
    // characters and long output that must be bounded and sanitized.
    system.add_command_sequence(
        &["systemctl", "is-active", "--quiet", "clamav-daemon"],
        vec![
            CommandOutput {
                exit_code: 4,
                stdout: String::new(),
                stderr: String::new(),
            },
            CommandOutput {
                exit_code: 4,
                stdout: String::new(),
                stderr: String::new(),
            },
        ],
    );
    system.add_command(
        &["systemctl", "enable", "--now", "clamav-daemon"],
        CommandOutput {
            exit_code: 1,
            stdout: String::new(),
            stderr: format!(
                "Failed to enable unit: \u{1b}[31mUnit clamav-daemon.service not found\u{1b}[0m {}",
                "x".repeat(400)
            ),
        },
    );
}

// ---------------------------------------------------------------------------
// Time synchronisation: alternative provider guard and systemctl causes
// ---------------------------------------------------------------------------

fn timesync_rule() -> Rule {
    Rule::from_toml_str(
        r##"
id = "timesync.timesyncd"
title = "Time synchronisation (systemd-timesyncd)"
description = "timesyncd policy."
severity = "medium"

[guard]
provider_services = ["chrony", "ntp"]
synchronized_argv = ["timedatectl", "show", "-p", "NTPSynchronized", "--value"]
synchronized_value = "yes"
skip_message = "alternative NTP provider `{provider}` is active and the clock is synchronised; the systemd-timesyncd-specific policy does not apply and no configuration was changed"
conflict_message = "alternative NTP provider `{provider}` is active but clock synchronisation could not be verified; the systemd-timesyncd-specific policy was not applied and no service was started or configuration written"

[[audit.checks]]
type = "file_contains"
path = "/etc/systemd/timesyncd.conf.d/99-adarga.conf"
all = ["NTP=ntp.ubuntu.com"]

[[audit.checks]]
type = "service_active"
name = "systemd-timesyncd"

[[audit.checks]]
type = "service_enabled"
name = "systemd-timesyncd"

[[apply.actions]]
type = "write_file"
path = "/etc/systemd/timesyncd.conf.d/99-adarga.conf"
mode = "0644"
content = """# Managed by adarga
[Time]
NTP=ntp.ubuntu.com
"""

[[apply.actions]]
type = "enable_service"
name = "systemd-timesyncd"

[[apply.actions]]
type = "restart_service"
name = "systemd-timesyncd"
"##,
    )
    .unwrap()
}

fn timesync_system_with_timesyncd_absent() -> MockSystem {
    let mut system = MockSystem::new();
    // No alternative provider active.
    system.add_command(
        &["systemctl", "is-active", "--quiet", "chrony"],
        CommandOutput::with_stdout(4, ""),
    );
    system.add_command(
        &["systemctl", "is-active", "--quiet", "ntp"],
        CommandOutput::with_stdout(4, ""),
    );
    system.add_command(
        &["systemctl", "is-active", "--quiet", "systemd-timesyncd"],
        CommandOutput {
            exit_code: 4,
            stdout: String::new(),
            stderr: "Failed to get unit file state for systemd-timesyncd.service".to_string(),
        },
    );
    system.add_command(
        &["systemctl", "is-enabled", "--quiet", "systemd-timesyncd"],
        CommandOutput::with_stdout(4, ""),
    );
    system
}

#[test]
fn timesync_passes_when_timesyncd_is_configured_active_and_enabled() {
    let mut system = MockSystem::new();
    system.add_file(
        "/etc/systemd/timesyncd.conf.d/99-adarga.conf",
        "[Time]\nNTP=ntp.ubuntu.com\n",
    );
    system.add_command(
        &["systemctl", "is-active", "--quiet", "chrony"],
        CommandOutput::with_stdout(4, ""),
    );
    system.add_command(
        &["systemctl", "is-active", "--quiet", "ntp"],
        CommandOutput::with_stdout(4, ""),
    );
    system.add_command(
        &["systemctl", "is-active", "--quiet", "systemd-timesyncd"],
        CommandOutput::with_stdout(0, ""),
    );
    system.add_command(
        &["systemctl", "is-enabled", "--quiet", "systemd-timesyncd"],
        CommandOutput::with_stdout(0, ""),
    );
    let outcome = audit(
        &system,
        &[timesync_rule()],
        &base_profile(),
        &empty_config(),
        None,
    )
    .unwrap();
    assert_eq!(outcome.records[0].status, RuleStatus::Pass);
}

#[test]
fn timesync_skips_when_alternative_provider_is_active_and_clock_verified() {
    let mut system = timesync_system_with_timesyncd_absent();
    system.add_command(
        &["systemctl", "is-active", "--quiet", "chrony"],
        CommandOutput::with_stdout(0, ""),
    );
    system.add_command(
        &["timedatectl", "show", "-p", "NTPSynchronized", "--value"],
        CommandOutput::with_stdout(0, "yes\n"),
    );
    let outcome = audit(
        &system,
        &[timesync_rule()],
        &base_profile(),
        &empty_config(),
        None,
    )
    .unwrap();
    let record = &outcome.records[0];
    assert_eq!(record.status, RuleStatus::Skipped);
    assert!(record.message.contains("chrony"), "{}", record.message);
    assert!(
        record.message.contains("synchronised"),
        "{}",
        record.message
    );
    assert!(
        record
            .message
            .contains("systemd-timesyncd-specific policy does not apply"),
        "{}",
        record.message
    );
    // Skipped, never PASS: success of the timesyncd policy is not inferred.
    assert_eq!(record.checks.len(), 1);
    assert_eq!(record.checks[0].summary, "external provider guard");
    assert!(record.checks[0].passed);

    // Apply must not write configuration or start/stop any service.
    let outcome = apply(
        &system,
        &[timesync_rule()],
        &base_profile(),
        &empty_config(),
        &opts(None, false),
    )
    .unwrap();
    assert_eq!(outcome.records[0].status, RuleStatus::Skipped);
    assert!(!system.file_exists("/etc/systemd/timesyncd.conf.d/99-adarga.conf"));
    let dangerous: Vec<_> = system
        .commands_run()
        .into_iter()
        .filter(|argv| {
            argv.first().map(String::as_str) == Some("systemctl")
                && matches!(
                    argv.get(1).map(String::as_str),
                    Some("enable") | Some("restart") | Some("start") | Some("reload")
                )
        })
        .collect();
    assert!(
        dangerous.is_empty(),
        "no service action expected: {dangerous:?}"
    );
}

#[test]
fn timesync_fails_without_remediation_when_provider_active_but_clock_unverified() {
    for (sync_output, expected) in [
        (
            CommandOutput {
                exit_code: 0,
                stdout: "no\n".to_string(),
                stderr: String::new(),
            },
            "not verified",
        ),
        (
            CommandOutput {
                exit_code: 1,
                stdout: String::new(),
                stderr: "\u{1b}[31mFailed to connect to bus\u{1b}[0m".to_string(),
            },
            "not verified",
        ),
    ] {
        let mut system = timesync_system_with_timesyncd_absent();
        system.add_command(
            &["systemctl", "is-active", "--quiet", "chrony"],
            CommandOutput::with_stdout(0, ""),
        );
        system.add_command(
            &["timedatectl", "show", "-p", "NTPSynchronized", "--value"],
            sync_output,
        );
        let outcome = apply(
            &system,
            &[timesync_rule()],
            &base_profile(),
            &empty_config(),
            &opts(None, false),
        )
        .unwrap();
        let record = &outcome.records[0];
        assert_eq!(record.status, RuleStatus::Failed);
        assert!(record.message.contains("chrony"), "{}", record.message);
        assert!(
            record.message.contains("could not be verified"),
            "{}",
            record.message
        );
        assert!(record.message.contains(expected), "{}", record.message);
        assert!(!record.message.contains('\u{1b}'));
        // Detected provider is not a verified synchronisation and nothing
        // was written or started.
        assert!(!system.file_exists("/etc/systemd/timesyncd.conf.d/99-adarga.conf"));
        let dangerous: Vec<_> = system
            .commands_run()
            .into_iter()
            .filter(|argv| {
                argv.first().map(String::as_str) == Some("systemctl")
                    && matches!(
                        argv.get(1).map(String::as_str),
                        Some("enable") | Some("restart") | Some("start") | Some("reload")
                    )
            })
            .collect();
        assert!(
            dangerous.is_empty(),
            "no service action expected: {dangerous:?}"
        );
    }
}

#[test]
fn timesync_conflict_when_synchronisation_probe_is_unavailable() {
    let mut system = timesync_system_with_timesyncd_absent();
    system.add_command(
        &["systemctl", "is-active", "--quiet", "chrony"],
        CommandOutput::with_stdout(0, ""),
    );
    // timedatectl is not programmed: CommandNotFound.
    let outcome = audit(
        &system,
        &[timesync_rule()],
        &base_profile(),
        &empty_config(),
        None,
    )
    .unwrap();
    let record = &outcome.records[0];
    assert_eq!(record.status, RuleStatus::Failed);
    assert!(record.message.contains("timedatectl"), "{}", record.message);
    assert!(
        record.message.contains("synchronisation is unverified"),
        "{}",
        record.message
    );
}

#[test]
fn timesync_reports_absent_disabled_and_bounded_systemctl_causes() {
    let system = timesync_system_with_timesyncd_absent();
    let outcome = audit(
        &system,
        &[timesync_rule()],
        &base_profile(),
        &empty_config(),
        None,
    )
    .unwrap();
    let record = &outcome.records[0];
    assert_eq!(record.status, RuleStatus::Failed);
    let details: Vec<String> = record
        .checks
        .iter()
        .map(|c| format!("{} — {}", c.summary, c.detail))
        .collect();
    let joined = details.join(" | ");
    assert!(
        joined.contains(
            "service active: systemd-timesyncd — not active: unit not found (systemctl exit 4)"
        ),
        "{joined}"
    );
    assert!(
        joined.contains(
            "service enabled: systemd-timesyncd — not enabled: unit not found (systemctl exit 4)"
        ),
        "{joined}"
    );

    // Disabled: is-active exit 3 with stderr, is-enabled exit 1.
    let mut system = timesync_system_with_timesyncd_absent();
    system.add_command(
        &["systemctl", "is-active", "--quiet", "systemd-timesyncd"],
        CommandOutput {
            exit_code: 3,
            stdout: String::new(),
            stderr: format!("inactive: \u{1b}[33mdead\u{1b}[0m {}", "y".repeat(600)),
        },
    );
    system.add_command(
        &["systemctl", "is-enabled", "--quiet", "systemd-timesyncd"],
        CommandOutput::with_stdout(1, ""),
    );
    let outcome = audit(
        &system,
        &[timesync_rule()],
        &base_profile(),
        &empty_config(),
        None,
    )
    .unwrap();
    let record = &outcome.records[0];
    assert_eq!(record.status, RuleStatus::Failed);
    let joined = record
        .checks
        .iter()
        .map(|c| format!("{} — {}", c.summary, c.detail))
        .collect::<Vec<_>>()
        .join(" | ");
    assert!(
        joined.contains(
            "service active: systemd-timesyncd — not active (systemctl exit 3: inactive: "
        ),
        "{joined}"
    );
    assert!(joined.contains("dead"), "{joined}");
    assert!(
        joined.contains(
            "service enabled: systemd-timesyncd — not enabled: disabled (systemctl exit 1)"
        ),
        "{joined}"
    );
    assert!(!joined.contains('\u{1b}'));
    // The stderr excerpt in the check detail is bounded.
    let active_detail = record
        .checks
        .iter()
        .find(|c| c.summary == "service active: systemd-timesyncd")
        .unwrap();
    assert!(
        active_detail.detail.chars().count() < 450,
        "{}",
        active_detail.detail
    );
}

#[test]
fn timesync_enable_failure_reports_sanitized_stderr() {
    let mut system = timesync_system_with_timesyncd_absent();
    system.add_command(
        &["systemctl", "enable", "--now", "systemd-timesyncd"],
        CommandOutput {
            exit_code: 1,
            stdout: String::new(),
            stderr:
                "Failed to enable unit: \u{1b}[31mUnit systemd-timesyncd.service not found\u{1b}[0m"
                    .to_string(),
        },
    );
    let outcome = apply(
        &system,
        &[timesync_rule()],
        &base_profile(),
        &empty_config(),
        &opts(None, false),
    )
    .unwrap();
    let record = &outcome.records[0];
    assert_eq!(record.status, RuleStatus::Failed);
    assert!(
        record.message.contains("systemctl failed (exit 1)"),
        "{}",
        record.message
    );
    assert!(
        record
            .message
            .contains("Unit systemd-timesyncd.service not found"),
        "{}",
        record.message
    );
    assert!(!record.message.contains('\u{1b}'));
}
