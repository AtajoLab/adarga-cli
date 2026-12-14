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
