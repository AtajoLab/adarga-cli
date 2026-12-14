// SPDX-License-Identifier: Apache-2.0
//! Plain views for `doctor`, `rules list|show` and `rollback`: aligned
//! key/value sections and the shared table style.

use adarga_core::{RollbackOutcome, Rule};

use super::RenderContext;
use crate::doctor::DoctorItem;

/// Label column width of the key/value sections.
const LABEL_WIDTH: usize = 22;

/// `adarga doctor` (text): grouped key/value report, summary line and the
/// next suggested command (S6).
pub fn doctor_report(items: &[DoctorItem], ctx: &RenderContext) -> String {
    let p = &ctx.palette;
    let mut out = String::new();
    out.push_str(&p.heading("adarga doctor — host report"));
    out.push_str("\n\n");

    let (host, tools): (Vec<&DoctorItem>, Vec<&DoctorItem>) = items
        .iter()
        .partition(|item| !item.label.starts_with("Tool `"));

    out.push_str(&p.heading("Host"));
    out.push('\n');
    for item in &host {
        out.push_str(&kv_line(&item.label, &item.value, p));
    }
    if !tools.is_empty() {
        out.push('\n');
        out.push_str(&p.heading("Tools"));
        out.push('\n');
        for item in &tools {
            let tool = item
                .label
                .strip_prefix("Tool `")
                .and_then(|rest| rest.strip_suffix('`'))
                .unwrap_or(&item.label);
            out.push_str(&kv_line(tool, &item.value, p));
        }
    }

    // Summary: tool coverage and root, both already in the item list so
    // the view stays pure.
    let present = tools
        .iter()
        .filter(|item| item.value.starts_with("present"))
        .count();
    let is_root = host
        .iter()
        .any(|item| item.label == "Running as root" && item.value == "yes");
    out.push('\n');
    let p = &ctx.palette;
    let sym = ctx.symbols;
    let missing = tools.len() - present;
    let coverage = if tools.is_empty() {
        p.dim("no tools probed").to_string()
    } else if missing == 0 {
        p.good(format!("{} every hardening tool is present", sym.ok()))
    } else {
        p.warn(format!(
            "{} {} of {} hardening tools present",
            sym.warn(),
            present,
            tools.len()
        ))
    };
    out.push_str(&format!(
        "{} {}{} {}\n",
        p.heading("Summary:"),
        coverage,
        p.dim(format!(" {} ", sym.dot())),
        if is_root {
            p.good("running as root")
        } else {
            p.warn("running without root")
        }
    ));
    out.push_str(&next_step_hint(is_root, p));
    out
}

fn next_step_hint(is_root: bool, p: &super::Palette) -> String {
    if is_root {
        format!(
            "{} {}\n",
            p.heading("Next step:"),
            p.accent("adarga audit --profile base")
        )
    } else {
        format!(
            "{} {}\n",
            p.heading("Next step:"),
            p.accent("sudo adarga audit --profile base")
        )
    }
}

fn kv_line(label: &str, value: &str, p: &super::Palette) -> String {
    // Host-derived text: control sequences are stripped before padding.
    let label = super::sanitize(label);
    let value = super::sanitize(value);
    let label = if label.chars().count() >= LABEL_WIDTH {
        label
    } else {
        format!("{label:<LABEL_WIDTH$}")
    };
    let value = if value.starts_with("present") {
        p.good(&value)
    } else if value.starts_with("absent") {
        p.warn(&value)
    } else {
        value
    };
    format!("  {label}  {value}\n")
}

/// `adarga rules list` (S9): one table with id, severity, references and
/// title, plus a summary line.
pub fn rules_list(rules: &[Rule], profiles: &[&str], ctx: &RenderContext) -> String {
    let mut table = comfy_table::Table::new();
    if !ctx.palette.enabled() {
        table.force_no_tty();
    }
    table
        .set_content_arrangement(comfy_table::ContentArrangement::Dynamic)
        .set_width(ctx.width)
        .load_style(comfy_table::presets::UTF8_FULL_CONDENSED)
        .set_header(["RULE", "SEVERITY", "ENS", "CIS", "TITLE"]);
    for rule in rules {
        table.add_row([
            comfy_table::Cell::new(&rule.id),
            comfy_table::Cell::new(rule.severity.as_str()),
            comfy_table::Cell::new(or_dash(&rule.refs.ens)),
            comfy_table::Cell::new(or_dash(&rule.refs.cis)),
            comfy_table::Cell::new(&rule.title),
        ]);
    }
    let mut out = table.trim_fmt();
    out.push('\n');
    let p = &ctx.palette;
    let rule_count = format!(
        "{} {}",
        rules.len(),
        if rules.len() == 1 { "rule" } else { "rules" }
    );
    out.push_str(&format!(
        "{} {} · {} ({}): {}\n",
        p.heading("Summary:"),
        rule_count,
        if profiles.len() == 1 {
            "profile"
        } else {
            "profiles"
        },
        profiles.join(", "),
        p.accent("adarga rules show <rule-id>")
    ));
    out
}

fn or_dash(value: &str) -> &str {
    if value.is_empty() {
        "-"
    } else {
        value
    }
}

/// `adarga rules show <id>` (S9): readable structured view of one rule.
pub fn rules_show(rule: &Rule, ctx: &RenderContext) -> String {
    let p = &ctx.palette;
    let mut out = String::new();
    out.push_str(&p.heading(format!("{} — {}", rule.id, rule.title)));
    out.push_str("\n\n");
    out.push_str(&kv_line("Severity", rule.severity.as_str(), p));
    if !rule.refs.ens.is_empty() {
        out.push_str(&kv_line("ENS", &rule.refs.ens, p));
    }
    if !rule.refs.cis.is_empty() {
        out.push_str(&kv_line("CIS", &rule.refs.cis, p));
    }
    if !rule.refs.ccn_stic.is_empty() {
        out.push_str(&kv_line("CCN-STIC", &rule.refs.ccn_stic, p));
    }
    let mut packages: Vec<&str> = rule.packages.required.iter().map(|s| s.as_str()).collect();
    packages.extend(rule.packages.optional.iter().map(|s| s.as_str()));
    if !packages.is_empty() {
        out.push_str(&kv_line("Packages", &packages.join(", "), p));
    }
    out.push_str(&kv_line(
        "Remediation",
        if rule.apply.is_some() {
            "available (`adarga apply`)"
        } else {
            "audit-only (no remediation)"
        },
        p,
    ));
    out.push_str(&kv_line(
        "Rollback",
        if rule.rollback_supported {
            rule.rollback.as_deref().unwrap_or("supported")
        } else {
            "not supported"
        },
        p,
    ));
    if let Some(platform) = &rule.platform {
        out.push_str(&kv_line("Platform", platform, p));
    }
    out.push('\n');
    for line in rule.description.lines() {
        out.push_str(line);
        out.push('\n');
    }
    out.push_str(&format!(
        "\n{} {}\n",
        p.heading("Next step:"),
        p.accent(format!("adarga apply --only {}", rule.id))
    ));
    out
}

/// `adarga rollback` result rows (S9): table plus a summary line.
pub fn rollback_results(
    results: &[(String, RollbackOutcome, Vec<String>)],
    ctx: &RenderContext,
) -> String {
    let mut table = comfy_table::Table::new();
    if !ctx.palette.enabled() {
        table.force_no_tty();
    }
    table
        .set_content_arrangement(comfy_table::ContentArrangement::Dynamic)
        .set_width(ctx.width)
        .load_style(comfy_table::presets::UTF8_FULL_CONDENSED)
        .set_header(["RULE", "RESULT"]);
    for (rule_id, outcome, _) in results {
        let (label, color) = match outcome {
            RollbackOutcome::Reverted => ("REVERTED", comfy_table::Color::Green),
            RollbackOutcome::PartiallyReverted => ("PARTIAL", comfy_table::Color::Yellow),
            RollbackOutcome::NothingToDo => ("NOTHING", comfy_table::Color::DarkGrey),
        };
        table.add_row([
            comfy_table::Cell::new(rule_id),
            comfy_table::Cell::new(label).fg(color),
        ]);
    }
    let mut out = table.trim_fmt();
    for (rule_id, _, notes) in results {
        for note in notes {
            out.push_str(&format!(
                "\n  {} {note}",
                ctx.palette.dim(format!("{rule_id}:"))
            ));
        }
    }
    if !results.is_empty() {
        out.push('\n');
    }
    let reverted = results
        .iter()
        .filter(|(_, o, _)| matches!(o, RollbackOutcome::Reverted))
        .count();
    let partial = results
        .iter()
        .filter(|(_, o, _)| matches!(o, RollbackOutcome::PartiallyReverted))
        .count();
    let nothing = results
        .iter()
        .filter(|(_, o, _)| matches!(o, RollbackOutcome::NothingToDo))
        .count();
    let p = &ctx.palette;
    let sym = ctx.symbols;
    let mut parts = Vec::new();
    if reverted > 0 {
        parts.push(p.good(format!("{} {reverted} reverted", sym.ok())));
    }
    if partial > 0 {
        parts.push(p.warn(format!("{} {partial} partially reverted", sym.warn())));
    }
    if nothing > 0 {
        parts.push(p.dim(format!("{} {nothing} nothing to do", sym.pointer())));
    }
    out.push_str(&format!(
        "{} {}\n",
        p.heading("Summary:"),
        if parts.is_empty() {
            p.dim("no rules").to_string()
        } else {
            parts.join(p.dim(format!(" {} ", ctx.symbols.dot())).as_str())
        }
    ));
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ui::RenderContext;

    fn item(label: &str, value: &str) -> DoctorItem {
        DoctorItem {
            label: label.to_string(),
            value: value.to_string(),
        }
    }

    #[test]
    fn doctor_report_groups_host_and_tools_and_suggests_next_step() {
        let ctx = RenderContext::plain();
        let out = doctor_report(
            &[
                item("Operating system", "Ubuntu 24.04 LTS"),
                item("Running as root", "yes"),
                item("Tool `ufw`", "present (firewall rule management)"),
                item("Tool `fail2ban-client`", "absent (brute-force protection)"),
            ],
            &ctx,
        );
        assert!(out.contains("Host"), "{out}");
        assert!(out.contains("Tools"));
        assert!(out.contains("Operating system"));
        assert!(out.contains("ufw"));
        assert!(out.contains("Summary:"));
        assert!(out.contains("1 of 2 hardening tools present"));
        assert!(out.contains("running as root"));
        assert!(out.contains("Next step: adarga audit --profile base"));
        // Key/value alignment: the value column starts at the same offset.
        let os = out
            .lines()
            .find(|l| l.contains("Operating system"))
            .unwrap();
        let root = out.lines().find(|l| l.contains("Running as root")).unwrap();
        assert_eq!(
            os.find("Ubuntu").unwrap(),
            root.find("yes").unwrap(),
            "value columns must align:\n{out}"
        );
    }

    #[test]
    fn doctor_suggests_sudo_when_not_root() {
        let ctx = RenderContext::plain();
        let out = doctor_report(&[item("Running as root", "no")], &ctx);
        assert!(out.contains("running without root"), "{out}");
        assert!(out.contains("sudo adarga audit"));
    }

    fn sample_rule() -> Rule {
        Rule::from_toml_str(
            r#"
id = "ssh.hardening"
title = "SSH daemon hardening"
description = "Restricts the SSH server configuration."
severity = "high"

[refs]
ens = "op.exp.8"

[[audit.checks]]
type = "command"
argv = ["true"]
[audit.checks.expect]
type = "exit_zero"
"#,
        )
        .unwrap()
    }

    #[test]
    fn rules_list_renders_table_and_summary() {
        let ctx = RenderContext::plain();
        let out = rules_list(&[sample_rule()], &["base", "container-host"], &ctx);
        assert!(out.contains("RULE"), "{out}");
        assert!(out.contains("ssh.hardening"));
        assert!(out.contains("op.exp.8"));
        assert!(out.contains("Summary: 1 rule"));
        assert!(out.contains("profiles (base, container-host)"));
    }

    #[test]
    fn rules_show_renders_sections_and_description() {
        let ctx = RenderContext::plain();
        let out = rules_show(&sample_rule(), &ctx);
        assert!(
            out.contains("ssh.hardening — SSH daemon hardening"),
            "{out}"
        );
        assert!(out.contains("Severity"));
        assert!(out.contains("ENS"));
        assert!(out.contains("op.exp.8"));
        assert!(out.contains("Restricts the SSH server configuration."));
        assert!(out.contains("adarga apply --only ssh.hardening"));
    }

    #[test]
    fn rollback_renders_table_notes_and_summary() {
        let ctx = RenderContext::plain();
        let results = vec![
            (
                "ssh.hardening".to_string(),
                RollbackOutcome::Reverted,
                vec!["restored /etc/ssh/sshd_config".to_string()],
            ),
            (
                "banner.legal".to_string(),
                RollbackOutcome::PartiallyReverted,
                vec!["file restored, service not restarted".to_string()],
            ),
            (
                "sudo.policy".to_string(),
                RollbackOutcome::NothingToDo,
                vec![],
            ),
        ];
        let out = rollback_results(&results, &ctx);
        assert!(out.contains("REVERTED"), "{out}");
        assert!(out.contains("PARTIAL"));
        assert!(out.contains("NOTHING"));
        assert!(out.contains("restored /etc/ssh/sshd_config"));
        assert!(out.contains("Summary:"));
        assert!(out.contains("1 reverted"));
        assert!(out.contains("1 partially reverted"));
        assert!(out.contains("1 nothing to do"));
    }
}
