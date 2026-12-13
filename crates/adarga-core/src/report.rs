// SPDX-License-Identifier: Apache-2.0
//! Report rendering for run records: text, JSON and HTML.
//!
//! The HTML report lists every rule with its ENS/CIS/CCN-STIC references
//! and result so it can be shown to a public-sector client as evidence.
//! It is rendered with a hand-rolled template: no extra dependencies, and
//! all values are HTML-escaped.

use crate::journal::{RuleRecord, RuleStatus, RunRecord};

#[derive(Debug, thiserror::Error)]
pub enum ReportError {
    #[error("unknown report format `{0}` (expected text, json or html)")]
    UnknownFormat(String),
    #[error("serialization: {0}")]
    Serialization(String),
}

/// Escape a string for safe embedding in HTML text content and attribute
/// values.
pub fn html_escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(c),
        }
    }
    out
}

/// Machine-readable label for a rule status.
pub fn status_label(status: RuleStatus) -> &'static str {
    match status {
        RuleStatus::Pass => "PASS",
        RuleStatus::Fixed => "FIXED",
        RuleStatus::Failed => "FAIL",
        RuleStatus::Skipped => "SKIP",
        RuleStatus::Error => "ERROR",
        RuleStatus::Planned => "PLANNED",
    }
}

/// CSS class used by the HTML report for a status.
fn status_class(status: RuleStatus) -> &'static str {
    match status {
        RuleStatus::Pass => "pass",
        RuleStatus::Fixed => "fixed",
        RuleStatus::Failed => "fail",
        RuleStatus::Skipped => "skip",
        RuleStatus::Error => "error",
        RuleStatus::Planned => "planned",
    }
}

fn severity_label(severity: &str) -> String {
    severity.to_uppercase()
}

/// Render a run record as plain text.
pub fn render_text(record: &RunRecord) -> String {
    let mut out = String::new();
    out.push_str(&format!("adarga run {}\n", record.run_id));
    out.push_str(&format!("profile: {}\n", record.profile));
    if record.dry_run {
        out.push_str("mode: dry-run (nothing was changed)\n");
    }
    out.push_str(&format!("started: {}\n\n", record.started_at));

    for rule in &record.rules {
        let refs = format_refs(rule);
        out.push_str(&format!(
            "[{}] {} ({}) — {}\n",
            status_label(rule.status),
            rule.id,
            severity_label(&rule.severity),
            refs
        ));
        out.push_str(&format!("  {}\n", rule.title));
        if !rule.message.is_empty() {
            for line in rule.message.lines() {
                out.push_str(&format!("  {line}\n"));
            }
        }
        for warning in &rule.warnings {
            out.push_str(&format!("  warning: {warning}\n"));
        }
        out.push('\n');
    }

    let counts = count_statuses(&record.rules);
    out.push_str(&format!(
        "summary: {} pass, {} fixed, {} failed, {} skipped, {} errors, {} planned\n",
        counts.pass, counts.fixed, counts.failed, counts.skipped, counts.error, counts.planned
    ));
    out
}

fn format_refs(rule: &RuleRecord) -> String {
    let mut parts = Vec::new();
    if !rule.refs.ens.is_empty() {
        parts.push(format!("ENS {}", rule.refs.ens));
    }
    if !rule.refs.cis.is_empty() {
        parts.push(format!("CIS {}", rule.refs.cis));
    }
    if !rule.refs.ccn_stic.is_empty() {
        // The CCN-STIC reference is a self-descriptive section string
        // ("CCN-STIC 610-25 Anexo C.x ..."), so it carries no prefix.
        parts.push(rule.refs.ccn_stic.clone());
    }
    if parts.is_empty() {
        "(no standard reference)".to_string()
    } else {
        parts.join(", ")
    }
}

/// Per-status counters for a set of records.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct StatusCounts {
    pub pass: usize,
    pub fixed: usize,
    pub failed: usize,
    pub skipped: usize,
    pub error: usize,
    pub planned: usize,
}

pub fn count_statuses(rules: &[RuleRecord]) -> StatusCounts {
    let mut counts = StatusCounts::default();
    for rule in rules {
        match rule.status {
            RuleStatus::Pass => counts.pass += 1,
            RuleStatus::Fixed => counts.fixed += 1,
            RuleStatus::Failed => counts.failed += 1,
            RuleStatus::Skipped => counts.skipped += 1,
            RuleStatus::Error => counts.error += 1,
            RuleStatus::Planned => counts.planned += 1,
        }
    }
    counts
}

/// Render a run record as JSON.
///
/// File contents are stripped: the report carries the path, mode, owner
/// and checksum of every backed-up file, never its content (D2).
pub fn render_json(record: &RunRecord) -> Result<String, ReportError> {
    let mut sanitized = record.clone();
    for rule in &mut sanitized.rules {
        for backup in &mut rule.files {
            backup.content = None;
        }
    }
    serde_json::to_string_pretty(&sanitized).map_err(|e| ReportError::Serialization(e.to_string()))
}

/// Render a run record as a self-contained HTML evidence report.
pub fn render_html(record: &RunRecord) -> Result<String, ReportError> {
    let counts = count_statuses(&record.rules);
    let mut rows = String::new();
    for rule in &record.rules {
        let status = status_label(rule.status);
        let class = status_class(rule.status);
        let refs = html_escape(&format_refs(rule));
        let message = html_escape(&rule.message);
        let mut warnings = String::new();
        for warning in &rule.warnings {
            warnings.push_str(&format!(
                "<div class=\"warning\">warning: {}</div>",
                html_escape(warning)
            ));
        }
        let mut checks = String::new();
        for check in rule
            .checks
            .iter()
            .chain(rule.post_checks.iter())
            .filter(|c| !c.passed)
        {
            checks.push_str(&format!(
                "<li>{} — {}</li>",
                html_escape(&check.summary),
                html_escape(&check.detail)
            ));
        }
        let failed_checks = if checks.is_empty() {
            String::new()
        } else {
            format!("<ul class=\"checks\">{checks}</ul>")
        };
        rows.push_str(&format!(
            "<tr class=\"{class}\"><td><code>{id}</code></td><td>{title}</td><td>{sev}</td>\
<td>{refs}</td><td><span class=\"badge {class}\">{status}</span></td>\
<td>{message}{warnings}{failed_checks}</td></tr>\n",
            id = html_escape(&rule.id),
            title = html_escape(&rule.title),
            sev = html_escape(&severity_label(&rule.severity)),
        ));
    }

    let mode_note = if record.dry_run {
        "Dry run: nothing on the host was changed."
    } else {
        "Remediation run: changes were journalled under /var/lib/adarga/runs."
    };

    Ok(format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>adarga report {run_id}</title>
<style>
body {{ font-family: system-ui, sans-serif; margin: 2rem; color: #1a1a1a; }}
h1 {{ font-size: 1.4rem; }}
table {{ border-collapse: collapse; width: 100%; }}
th, td {{ border: 1px solid #ccc; padding: 0.5rem; text-align: left; vertical-align: top; }}
th {{ background: #f3f3f3; }}
.badge {{ font-weight: 600; padding: 0.1rem 0.5rem; border-radius: 0.25rem; }}
.badge.pass, .badge.fixed {{ background: #d8f5d8; }}
.badge.fail, .badge.error {{ background: #f8d8d8; }}
.badge.skip {{ background: #eee; }}
.badge.planned {{ background: #fdf3d8; }}
.warning {{ color: #8a6d00; }}
ul.checks {{ margin: 0.3rem 0 0 1rem; }}
.meta {{ color: #555; }}
</style>
</head>
<body>
<h1>adarga hardening report</h1>
<p class="meta">run <code>{run_id}</code> &middot; profile <strong>{profile}</strong> &middot; started {started}</p>
<p class="meta">{mode_note}</p>
<p>Results: {pass} pass &middot; {fixed} fixed &middot; {failed} failed &middot; {skipped} skipped &middot; {errors} errors &middot; {planned} planned</p>
<table>
<thead><tr><th>Rule</th><th>Title</th><th>Severity</th><th>Standard references</th><th>Result</th><th>Details</th></tr></thead>
<tbody>
{rows}</tbody>
</table>
</body>
</html>
"#,
        run_id = html_escape(&record.run_id),
        profile = html_escape(&record.profile),
        started = html_escape(&record.started_at),
        pass = counts.pass,
        fixed = counts.fixed,
        failed = counts.failed,
        skipped = counts.skipped,
        errors = counts.error,
        planned = counts.planned,
        rows = rows,
    ))
}

/// Render according to the requested format name.
pub fn render_run(record: &RunRecord, format: &str) -> Result<String, ReportError> {
    match format {
        "text" => Ok(render_text(record)),
        "json" => render_json(record),
        "html" => render_html(record),
        other => Err(ReportError::UnknownFormat(other.to_string())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::journal::{CheckEvidence, CommandEvidence, FileBackup, ServiceOp};

    fn sample() -> RunRecord {
        RunRecord {
            run_id: "20260214T101500Z-p42-1".to_string(),
            started_at: "2026-02-14T10:15:00Z".to_string(),
            finished_at: "2026-02-14T10:15:42Z".to_string(),
            profile: "base".to_string(),
            dry_run: false,
            rolled_back: false,
            rules: vec![
                RuleRecord {
                    id: "banner.legal".to_string(),
                    title: "Legal banner <demo>".to_string(),
                    severity: "low".to_string(),
                    refs: crate::rule::Refs {
                        ens: "op.exp.8".to_string(),
                        cis: "banner_issue_net".to_string(),
                        ccn_stic: String::new(),
                    },
                    status: RuleStatus::Fixed,
                    message: "remediated and verified".to_string(),
                    checks: vec![CheckEvidence {
                        summary: "file contains: /etc/issue".to_string(),
                        passed: false,
                        detail: "missing: Authorized uses only".to_string(),
                    }],
                    post_checks: vec![CheckEvidence {
                        summary: "file contains: /etc/issue".to_string(),
                        passed: true,
                        detail: "all patterns present".to_string(),
                    }],
                    files: vec![FileBackup {
                        path: "/etc/issue".to_string(),
                        existed: true,
                        content: Some("old\n".to_string()),
                        checksum: None,
                        content_protected: false,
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
                    warnings: vec!["freshclam reported: db current".to_string()],
                    rollback_supported: true,
                },
                RuleRecord {
                    id: "swap.audit".to_string(),
                    title: "Swap audit".to_string(),
                    severity: "low".to_string(),
                    refs: Default::default(),
                    status: RuleStatus::Pass,
                    message: "compliant".to_string(),
                    checks: Vec::new(),
                    post_checks: Vec::new(),
                    files: Vec::new(),
                    services: Vec::new(),
                    commands: Vec::new(),
                    warnings: Vec::new(),
                    rollback_supported: true,
                },
            ],
        }
    }

    #[test]
    fn text_report_lists_rules_refs_and_summary() {
        let text = render_text(&sample());
        assert!(text.contains("adarga run 20260214T101500Z-p42-1"));
        assert!(text.contains("profile: base"));
        assert!(text.contains("[FIXED] banner.legal (LOW) — ENS op.exp.8, CIS banner_issue_net"));
        assert!(text.contains("[PASS] swap.audit (LOW)"));
        assert!(text.contains("warning: freshclam"));
        assert!(text.contains("summary: 1 pass, 1 fixed, 0 failed"));
    }

    #[test]
    fn json_report_roundtrips() {
        let json = render_json(&sample()).unwrap();
        let parsed: RunRecord = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.run_id, sample().run_id);
        assert_eq!(parsed.rules[0].refs.ens, "op.exp.8");
        assert!(json.contains("\"status\": \"fixed\""));
    }

    #[test]
    fn html_report_escapes_and_shows_refs() {
        let html = render_html(&sample()).unwrap();
        // Title with angle brackets must be escaped.
        assert!(html.contains("Legal banner &lt;demo&gt;"));
        assert!(html.contains("ENS op.exp.8, CIS banner_issue_net"));
        assert!(html.contains("class=\"badge fixed\""));
        assert!(html.contains("Results: 1 pass &middot; 1 fixed"));
        // No unescaped angle-bracket injection from message content.
        assert!(!html.contains("<script>"));
    }

    #[test]
    fn unknown_format_is_rejected() {
        assert!(matches!(
            render_run(&sample(), "yaml").unwrap_err(),
            ReportError::UnknownFormat(_)
        ));
    }

    #[test]
    fn html_escape_handles_all_specials() {
        assert_eq!(html_escape("a<b>&\"'"), "a&lt;b&gt;&amp;&quot;&#39;");
    }

    #[test]
    fn dry_run_reports_note() {
        let mut record = sample();
        record.dry_run = true;
        let text = render_text(&record);
        assert!(text.contains("dry-run"));
        let html = render_html(&record).unwrap();
        assert!(html.contains("Dry run"));
    }
}
