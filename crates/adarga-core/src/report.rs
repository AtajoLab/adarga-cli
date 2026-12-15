// SPDX-License-Identifier: Apache-2.0
//! Report rendering for run records: text, JSON and HTML.
//!
//! Reports only read the evidence stored in the run manifest: they never
//! run commands or inspect the host. The text report is compact human
//! English that fits 80 columns and never emits ANSI escapes; standard
//! references and detailed diagnostics are reserved for `--verbose` and
//! the HTML report. The HTML report separates the initial state, the
//! changes, the final verification and the warnings, each labelled with
//! its phase, and escapes every dynamic value.

use crate::journal::{CheckEvidence, RuleRecord, RuleStatus, RunRecord};

#[derive(Debug, thiserror::Error)]
pub enum ReportError {
    #[error("unknown report format `{0}` (expected text, json or html)")]
    UnknownFormat(String),
    #[error("serialization: {0}")]
    Serialization(String),
}

/// Maximum line width of the plain-text report: readable on an 80-column
/// terminal whether it is printed or redirected.
pub const TEXT_WIDTH: usize = 80;

/// Text report detail level. References and extensive diagnostics stay
/// out of the default terminal report and appear with `--verbose` (and in
/// the HTML report, which always carries the full evidence).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TextReportOptions {
    pub verbose: bool,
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

/// Strip ASCII control characters (including ESC) from stored evidence
/// before it reaches a terminal or an HTML report. Line breaks and tabs
/// collapse to a single space so each value stays readable on one line.
fn sanitize_text(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut last_space = false;
    for ch in text.chars() {
        match ch {
            '\n' | '\r' | '\t' => {
                if !last_space {
                    out.push(' ');
                    last_space = true;
                }
            }
            c if (c as u32) < 0x20 || c == '\u{7f}' => {}
            c => {
                out.push(c);
                last_space = false;
            }
        }
    }
    out.trim().to_string()
}

/// Bounded, control-character-free excerpt of stored evidence.
fn bounded(text: &str, limit: usize) -> String {
    let clean = sanitize_text(text);
    if clean.chars().count() <= limit {
        return clean;
    }
    let cut: String = clean.chars().take(limit).collect();
    format!("{}…", cut.trim_end())
}

/// Sanitize and HTML-escape one dynamic value.
fn esc(text: &str) -> String {
    html_escape(&sanitize_text(text))
}

/// Sanitize, bound and HTML-escape a stored evidence excerpt.
fn esc_bounded(text: &str, limit: usize) -> String {
    html_escape(&bounded(text, limit))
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

/// Human-readable UTC date for an RFC 3339 timestamp, e.g.
/// `2026-02-14 10:15 UTC`. Falls back to the sanitized raw value.
fn readable_date(rfc3339: &str) -> String {
    let raw = sanitize_text(rfc3339);
    let bytes = raw.as_bytes();
    let digits = |range: std::ops::Range<usize>| {
        bytes
            .get(range)
            .is_some_and(|slice| slice.iter().all(u8::is_ascii_digit))
    };
    if raw.len() >= 17
        && raw.ends_with('Z')
        && bytes[4] == b'-'
        && bytes[7] == b'-'
        && (bytes[10] == b'T' || bytes[10] == b' ')
        && bytes[13] == b':'
        && digits(0..4)
        && digits(5..7)
        && digits(8..10)
        && digits(11..13)
        && digits(14..16)
    {
        format!("{} {} UTC", &raw[..10], &raw[11..16])
    } else {
        raw
    }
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

/// Word-wrap `text` to `width` columns. Every stored line is sanitized
/// first, and a token longer than the width is hard-split so no output
/// line can ever exceed the column budget.
fn wrap_text(text: &str, width: usize) -> Vec<String> {
    let width = width.max(12);
    let mut lines = Vec::new();
    for raw in text.split('\n') {
        let clean = sanitize_text(raw);
        if clean.is_empty() {
            lines.push(String::new());
            continue;
        }
        let mut current = String::new();
        let mut current_len = 0usize;
        for word in clean.split_whitespace() {
            let mut remaining: Vec<char> = word.chars().collect();
            while remaining.len() > width {
                if !current.is_empty() {
                    lines.push(std::mem::take(&mut current));
                    current_len = 0;
                }
                let chunk: String = remaining.drain(..width).collect();
                lines.push(chunk);
            }
            let word: String = remaining.into_iter().collect();
            if word.is_empty() {
                continue;
            }
            let word_len = word.chars().count();
            if current.is_empty() {
                current = word;
                current_len = word_len;
            } else if current_len + 1 + word_len <= width {
                current.push(' ');
                current.push_str(&word);
                current_len += 1 + word_len;
            } else {
                lines.push(std::mem::take(&mut current));
                current = word;
                current_len = word_len;
            }
        }
        if !current.is_empty() {
            lines.push(current);
        }
    }
    lines
}

/// Append `text` wrapped so that every line fits `TEXT_WIDTH`, with
/// `prefix` on the first line and matching spaces on continuation lines.
fn push_wrapped(out: &mut String, prefix: &str, text: &str) {
    let prefix_len = prefix.chars().count();
    let budget = TEXT_WIDTH.saturating_sub(prefix_len).max(12);
    let lines = wrap_text(text, budget);
    if lines.is_empty() {
        out.push_str(prefix.trim_end());
        out.push('\n');
        return;
    }
    for (index, line) in lines.iter().enumerate() {
        if index == 0 {
            out.push_str(prefix);
            out.push_str(line);
        } else {
            out.push_str(&" ".repeat(prefix_len));
            out.push_str(line);
        }
        out.push('\n');
    }
}

/// A safe, read-only next step derived from the record itself. Nothing is
/// invented: the suggestion only points at reviewing the recorded
/// evidence or re-running a read-only check.
fn safe_next_step(rule: &RuleRecord) -> String {
    let message = rule.message.to_lowercase();
    match rule.status {
        RuleStatus::Failed | RuleStatus::Error => {
            if message.contains("validation incompatible") {
                format!(
                    "reconcile the host validator with the rule's policy, then re-run `adarga audit --only {}` (read-only)",
                    rule.id
                )
            } else if message.contains("requires root") {
                "re-run as root to check this rule".to_string()
            } else {
                format!(
                    "review the cause, then re-run `adarga audit --only {}` (read-only)",
                    rule.id
                )
            }
        }
        RuleStatus::Fixed if !rule.warnings.is_empty() => {
            "review the warning before relying on this result".to_string()
        }
        RuleStatus::Skipped => {
            if message.contains("requires root") {
                "re-run as root to check this rule".to_string()
            } else if message.contains("container") {
                "run on a non-container host to check this rule".to_string()
            } else if message.contains("provider") {
                "verify the alternative provider independently; this rule was not applied"
                    .to_string()
            } else {
                "no changes were made by this rule; review the stated reason".to_string()
            }
        }
        RuleStatus::Planned => {
            "nothing was changed; re-run without --dry-run after reviewing the plan".to_string()
        }
        _ => String::new(),
    }
}

/// Drop the raw tail of an engine message (`Next:` and `Validator output`)
/// so the default text report never repeats a second next step or dumps
/// temporary validator paths and configuration fragments. The full
/// message stays in the record, `--verbose`, HTML and JSON.
fn strip_raw_diagnostics(message: &str) -> String {
    let mut text = message;
    for marker in [" Next:", " Validator output:", "Validator output:"] {
        if let Some(index) = text.find(marker) {
            text = &text[..index];
        }
    }
    text.trim().to_string()
}

/// Condense a `validation incompatible` diagnosis into the short human
/// cause: validator implementation and rejected settings when recorded,
/// plus the not-installed note only when the evidence states it.
fn human_validation_cause(message: &str) -> Option<String> {
    if !message
        .to_ascii_lowercase()
        .contains("validation incompatible")
    {
        return None;
    }
    let validator = message.split_once("host ").and_then(|(_, rest)| {
        let end = rest
            .find("rejects required settings")
            .or_else(|| rest.find("reject"))?;
        let value = rest[..end].trim();
        if value.is_empty() {
            None
        } else {
            Some(value.to_string())
        }
    });
    let settings = message
        .find("rejects required settings:")
        .map(|index| &message[index + "rejects required settings:".len()..])
        .map(|rest| {
            let end = rest.find('.').unwrap_or(rest.len());
            rest[..end].trim().to_string()
        })
        .filter(|value| !value.is_empty());
    let mut cause = match validator {
        Some(validator) => {
            let mut cause =
                format!("validation incompatible: the host {validator} rejects required settings");
            if let Some(settings) = settings {
                cause.push_str(": ");
                cause.push_str(&bounded(&settings, 160));
            }
            cause
        }
        None => strip_raw_diagnostics(message)
            .trim_end_matches('.')
            .trim()
            .to_string(),
    };
    if message.to_ascii_lowercase().contains("not installed")
        && !cause.to_ascii_lowercase().contains("not installed")
    {
        cause.push_str("; the file was NOT installed");
    }
    Some(cause)
}

/// Condense a `validation failed` diagnosis: keep the exit code and the
/// first diagnostic sentence, dropping temporary candidate paths, caret
/// lines and sudoers `Defaults ...` fragments.
fn human_validation_failed(message: &str) -> String {
    let cleaned = strip_raw_diagnostics(message);
    let without_defaults = match cleaned.find(" Defaults ") {
        Some(index) => &cleaned[..index],
        None => &cleaned,
    };
    let tokens: Vec<&str> = without_defaults
        .split_whitespace()
        .filter(|token| !token.contains("/validate/"))
        .collect();
    bounded(&tokens.join(" "), 200)
}

/// Short human cause used by the default text report. Raw diagnostics,
/// temporary paths and exit codes for validator incompatibility stay in
/// `--verbose` and HTML/JSON evidence.
fn human_cause(rule: &RuleRecord) -> String {
    let message = sanitize_text(&rule.message);
    if message.is_empty() {
        return String::new();
    }
    if let Some(cause) = human_validation_cause(&message) {
        return cause;
    }
    if message
        .to_ascii_lowercase()
        .starts_with("validation failed")
    {
        return human_validation_failed(&message);
    }
    if rule.status == RuleStatus::Failed && message.contains("ufw policy:") {
        if let Some(detail) = rule
            .post_checks
            .iter()
            .chain(rule.checks.iter())
            .find(|check| !check.passed && !check.detail.trim().is_empty())
            .map(|check| sanitize_text(&check.detail))
        {
            return format!("ufw policy check failed: {detail}");
        }
        // Never echo the check summary that names `active` when the
        // firewall is not active. Without stored check detail, extract the
        // failure detail in parentheses when present.
        if let Some(index) = message.find(" (") {
            let detail = &message[index + 2..];
            let detail = detail.strip_suffix(')').unwrap_or(detail).trim();
            if !detail.is_empty() {
                return format!("ufw policy check failed: {detail}");
            }
        }
        return message.replace("ufw policy: active, ", "ufw policy: ");
    }
    strip_raw_diagnostics(&message)
}

/// Render a run record as compact human plain text (80 columns, no ANSI).
pub fn render_text(record: &RunRecord) -> String {
    render_text_with(record, TextReportOptions::default())
}

/// Render a run record as plain text with optional verbose detail.
///
/// The default view is the terminal report: header with run, profile,
/// readable dates and clear counts; then findings ordered by severity,
/// status and name with the cause and a safe next step when the evidence
/// provides one. FIXED rules that carry warnings are listed without
/// double counting them as failures. Standard references and detailed
/// check/command evidence appear only with `verbose = true`.
pub fn render_text_with(record: &RunRecord, options: TextReportOptions) -> String {
    let counts = count_statuses(&record.rules);
    let fixed_with_warnings = record
        .rules
        .iter()
        .filter(|r| r.status == RuleStatus::Fixed && !r.warnings.is_empty())
        .count();
    let mut out = String::new();
    out.push_str("adarga run report\n");
    push_wrapped(&mut out, "  Run:      ", &sanitize_text(&record.run_id));
    push_wrapped(&mut out, "  Profile:  ", &sanitize_text(&record.profile));
    push_wrapped(&mut out, "  Started:  ", &readable_date(&record.started_at));
    if !record.finished_at.is_empty() {
        push_wrapped(
            &mut out,
            "  Finished: ",
            &readable_date(&record.finished_at),
        );
    }
    let mode = if record.dry_run {
        "dry-run (nothing was changed)"
    } else if record.rolled_back {
        "remediation run (rolled back)"
    } else {
        "remediation run"
    };
    out.push_str(&format!("  Mode:     {mode}\n"));
    let total = record.rules.len();
    let rule_word = if total == 1 { "rule" } else { "rules" };
    push_wrapped(
        &mut out,
        "  Results:  ",
        &format!(
            "{total} {rule_word}: {} pass, {} fixed, {} fail, {} skip, {} error, {} planned",
            counts.pass, counts.fixed, counts.failed, counts.skipped, counts.error, counts.planned
        ),
    );
    if fixed_with_warnings > 0 {
        let noun = if fixed_with_warnings == 1 {
            "rule".to_string()
        } else {
            "rules".to_string()
        };
        push_wrapped(
            &mut out,
            "  Warnings: ",
            &format!(
                "{fixed_with_warnings} fixed {noun} with warnings, counted once as fixed (not as failures)"
            ),
        );
    }
    out.push('\n');

    // Findings: failures, errors, skipped rules and FIXED-with-warnings,
    // ordered by severity, then status, then rule name.
    let mut findings: Vec<&RuleRecord> = record
        .rules
        .iter()
        .filter(|r| match r.status {
            RuleStatus::Pass => false,
            RuleStatus::Fixed => !r.warnings.is_empty(),
            _ => true,
        })
        .collect();
    findings.sort_by(|a, b| {
        severity_rank(&a.severity)
            .cmp(&severity_rank(&b.severity))
            .then_with(|| finding_rank(a).cmp(&finding_rank(b)))
            .then_with(|| a.id.cmp(&b.id))
    });
    if findings.is_empty() {
        out.push_str("Findings: none (no failures, errors, skipped rules or warnings)\n");
    } else {
        out.push_str(&format!("Findings ({})\n", findings.len()));
        for rule in &findings {
            let severity = sanitize_text(&rule.severity);
            let id = sanitize_text(&rule.id);
            let title = sanitize_text(&rule.title);
            let prefix = format!("[{}] {}  {} — ", status_label(rule.status), severity, id);
            push_wrapped(&mut out, &prefix, &title);
            let fixed_with_warnings = rule.status == RuleStatus::Fixed
                && rule.warnings.iter().any(|w| !w.trim().is_empty());
            if !fixed_with_warnings {
                let message = match rule.status {
                    RuleStatus::Failed | RuleStatus::Error => human_cause(rule),
                    _ => strip_raw_diagnostics(&sanitize_text(&rule.message)),
                };
                if !message.is_empty() {
                    let label = match rule.status {
                        RuleStatus::Failed | RuleStatus::Error => "  cause:   ",
                        RuleStatus::Skipped => "  reason:  ",
                        _ => "  detail:  ",
                    };
                    push_wrapped(&mut out, label, &message);
                }
            }
            for warning in &rule.warnings {
                let warning = sanitize_text(warning);
                if !warning.is_empty() {
                    push_wrapped(&mut out, "  warning: ", &warning);
                }
            }
            let next = safe_next_step(rule);
            if !next.is_empty() {
                push_wrapped(&mut out, "  next:    ", &next);
            }
            out.push('\n');
        }
    }

    if options.verbose {
        out.push_str("Rule details (--verbose)\n");
        push_wrapped(
            &mut out,
            "  timestamps: ",
            &format!(
                "started {}; finished {}",
                sanitize_text(&record.started_at),
                if record.finished_at.is_empty() {
                    "(not recorded)".to_string()
                } else {
                    sanitize_text(&record.finished_at)
                }
            ),
        );
        for rule in &record.rules {
            let severity = sanitize_text(&rule.severity);
            let id = sanitize_text(&rule.id);
            let title = sanitize_text(&rule.title);
            let prefix = format!("[{}] {}  {} — ", status_label(rule.status), severity, id);
            push_wrapped(&mut out, &prefix, &title);
            push_wrapped(
                &mut out,
                "  references: ",
                &sanitize_text(&format_refs(rule)),
            );
            push_wrapped(&mut out, "  message:    ", &sanitize_text(&rule.message));
            push_wrapped(
                &mut out,
                "  initial state: ",
                if rule.checks.is_empty() {
                    "no audit evidence recorded"
                } else {
                    ""
                },
            );
            for check in &rule.checks {
                push_wrapped(
                    &mut out,
                    "    ",
                    &format!(
                        "{} {} — {}",
                        if check.passed { "OK  " } else { "FAIL" },
                        sanitize_text(&check.summary),
                        sanitize_text(&check.detail)
                    ),
                );
            }
            push_wrapped(
                &mut out,
                "  final verification: ",
                if rule.post_checks.is_empty() {
                    "not recorded"
                } else {
                    ""
                },
            );
            for check in &rule.post_checks {
                push_wrapped(
                    &mut out,
                    "    ",
                    &format!(
                        "{} {} — {}",
                        if check.passed { "OK  " } else { "FAIL" },
                        sanitize_text(&check.summary),
                        sanitize_text(&check.detail)
                    ),
                );
            }
            if !rule.files.is_empty() || !rule.services.is_empty() {
                push_wrapped(&mut out, "  changes:", "");
                for backup in &rule.files {
                    push_wrapped(
                        &mut out,
                        "    ",
                        &format!(
                            "file {} (existed: {}; backup recorded: {})",
                            sanitize_text(&backup.path),
                            backup.existed,
                            backup.content.is_some()
                        ),
                    );
                }
                for service in &rule.services {
                    push_wrapped(
                        &mut out,
                        "    ",
                        &format!(
                            "service {} {}",
                            sanitize_text(&service.name),
                            sanitize_text(&service.op)
                        ),
                    );
                }
            }
            for warning in &rule.warnings {
                push_wrapped(&mut out, "  warning: ", &sanitize_text(warning));
            }
            if !rule.commands.is_empty() {
                push_wrapped(&mut out, "  commands:", "");
                for command in &rule.commands {
                    let mut text = format!(
                        "{} (exit {})",
                        sanitize_text(&command.argv),
                        command.exit_code
                    );
                    if !command.stderr_excerpt.trim().is_empty() {
                        text.push_str(&format!(
                            " stderr: {}",
                            bounded(&command.stderr_excerpt, 200)
                        ));
                    }
                    if !command.stdout_excerpt.trim().is_empty() {
                        text.push_str(&format!(
                            " stdout: {}",
                            bounded(&command.stdout_excerpt, 200)
                        ));
                    }
                    push_wrapped(&mut out, "    ", &text);
                }
            }
            out.push('\n');
        }
    }
    out
}

fn severity_rank(severity: &str) -> u8 {
    match severity.to_lowercase().as_str() {
        "high" => 0,
        "medium" => 1,
        "low" => 2,
        _ => 3,
    }
}

fn finding_rank(rule: &RuleRecord) -> u8 {
    match rule.status {
        RuleStatus::Failed => 0,
        RuleStatus::Error => 1,
        RuleStatus::Fixed => 2,
        RuleStatus::Skipped => 3,
        RuleStatus::Planned => 4,
        RuleStatus::Pass => 5,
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
/// and checksum of every backed-up file, never its content (D2). The
/// JSON shape stays compatible with the run manifests and earlier
/// releases.
pub fn render_json(record: &RunRecord) -> Result<String, ReportError> {
    let mut sanitized = record.clone();
    for rule in &mut sanitized.rules {
        for backup in &mut rule.files {
            backup.content = None;
        }
    }
    serde_json::to_string_pretty(&sanitized).map_err(|e| ReportError::Serialization(e.to_string()))
}

fn html_checks(checks: &[CheckEvidence]) -> String {
    if checks.is_empty() {
        return String::new();
    }
    let mut items = String::new();
    for check in checks {
        let class = if check.passed { "ok" } else { "fail" };
        let outcome = if check.passed { "passed" } else { "failed" };
        items.push_str(&format!(
            "<li class=\"{class}\"><span class=\"outcome\">{outcome}</span> <code>{summary}</code> — {detail}</li>\n",
            summary = esc(&check.summary),
            detail = esc_bounded(&check.detail, 600),
        ));
    }
    format!("<ul class=\"checks\">{items}</ul>")
}

/// Changes recorded during the apply phase: file backups (metadata only)
/// and service operations. No file content is ever rendered.
fn html_changes(rule: &RuleRecord) -> String {
    let mut items = String::new();
    for backup in &rule.files {
        let existence = if backup.existed {
            "file existed; backup recorded"
        } else {
            "file did not exist; recorded as new"
        };
        items.push_str(&format!(
            "<li><code>{}</code> — {existence}{}</li>\n",
            esc(&backup.path),
            backup
                .mode
                .map(|mode| format!(", mode {:o}", mode))
                .unwrap_or_default()
        ));
    }
    for service in &rule.services {
        items.push_str(&format!(
            "<li>service <code>{}</code>: {}</li>\n",
            esc(&service.name),
            esc(&service.op)
        ));
    }
    if items.is_empty() {
        return "<p class=\"meta\">No changes recorded (no write or service action).</p>"
            .to_string();
    }
    format!("<ul class=\"changes\">{items}</ul>")
}

/// Recorded command evidence (all phases); kept separate from the change
/// list and from the final verification so nothing is conflated.
fn html_commands(rule: &RuleRecord) -> String {
    if rule.commands.is_empty() {
        return String::new();
    }
    let mut items = String::new();
    for command in &rule.commands {
        let mut detail = String::new();
        if !command.stderr_excerpt.trim().is_empty() {
            detail.push_str(&format!(
                " <span class=\"stream\">stderr:</span> {}",
                esc_bounded(&command.stderr_excerpt, 600)
            ));
        }
        if !command.stdout_excerpt.trim().is_empty() {
            detail.push_str(&format!(
                " <span class=\"stream\">stdout:</span> {}",
                esc_bounded(&command.stdout_excerpt, 600)
            ));
        }
        items.push_str(&format!(
            "<li><code>{}</code> (exit {}){detail}</li>\n",
            esc(&command.argv),
            command.exit_code
        ));
    }
    format!(
        "<div class=\"phase\">Command evidence (all phases)</div><ul class=\"commands\">{items}</ul>"
    )
}

/// Render a run record as a self-contained HTML evidence report.
///
/// Every rule row separates four labelled phases: the initial state
/// (audit checks), the recorded changes, the final verification (post
/// apply checks) and the warnings recorded in the apply phase. A phase
/// with no stored evidence is labelled "Not recorded" instead of being
/// inferred as success. All dynamic values are sanitized and
/// HTML-escaped.
pub fn render_html(record: &RunRecord) -> Result<String, ReportError> {
    let counts = count_statuses(&record.rules);
    let fixed_with_warnings = record
        .rules
        .iter()
        .filter(|r| r.status == RuleStatus::Fixed && !r.warnings.is_empty())
        .count();
    let mut rows = String::new();
    for rule in &record.rules {
        let status = status_label(rule.status);
        let class = status_class(rule.status);
        let refs = esc(&format_refs(rule));
        let message = esc(&rule.message);
        let mut warnings = String::new();
        for warning in &rule.warnings {
            warnings.push_str(&format!(
                "<li class=\"warning\">{}</li>\n",
                esc_bounded(warning, 800)
            ));
        }
        let warnings_cell = if warnings.is_empty() {
            "<div class=\"phase\">Warnings (apply phase)</div><p class=\"meta\">None recorded.</p>"
                .to_string()
        } else {
            format!(
                "<div class=\"phase\">Warnings (apply phase)</div><ul class=\"warnings\">{warnings}</ul>"
            )
        };
        let initial = if rule.checks.is_empty() {
            "<div class=\"phase\">Initial state (audit phase)</div><p class=\"meta\">No audit evidence recorded.</p>".to_string()
        } else {
            format!(
                "<div class=\"phase\">Initial state (audit phase)</div>{}",
                html_checks(&rule.checks)
            )
        };
        let changes = format!(
            "<div class=\"phase\">Changes (apply phase)</div>{}{}",
            html_changes(rule),
            html_commands(rule)
        );
        let verification = if rule.post_checks.is_empty() {
            "<div class=\"phase\">Final verification (verify phase)</div><p class=\"meta\">Not recorded.</p>".to_string()
        } else {
            format!(
                "<div class=\"phase\">Final verification (verify phase)</div>{}",
                html_checks(&rule.post_checks)
            )
        };
        rows.push_str(&format!(
            "<tr class=\"{class}\"><td><code>{id}</code><div class=\"severe\">{sev}</div></td>\
<td>{title}</td><td>{refs}</td>\
<td><span class=\"badge {class}\">{status}</span><div class=\"message\">{message}</div></td>\
<td>{initial}</td><td>{changes}</td><td>{verification}</td><td>{warnings_cell}</td></tr>\n",
            id = esc(&rule.id),
            sev = esc(&severity_label(&rule.severity)),
            title = esc(&rule.title),
        ));
    }

    let mode_note = if record.dry_run {
        "Dry run: nothing on the host was changed.".to_string()
    } else if record.rolled_back {
        "Remediation run: this run was rolled back.".to_string()
    } else {
        "Remediation run: changes were journalled under /var/lib/adarga/runs.".to_string()
    };
    let warnings_note = if fixed_with_warnings > 0 {
        format!(" &middot; {fixed_with_warnings} fixed with warnings (counted once as fixed)")
    } else {
        String::new()
    };
    let finished = if record.finished_at.is_empty() {
        String::new()
    } else {
        format!(
            " &middot; finished {}",
            esc(&readable_date(&record.finished_at))
        )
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
.phase {{ font-weight: 600; font-size: 0.8rem; color: #444; margin-bottom: 0.2rem; }}
.outcome {{ font-weight: 600; }}
li.ok .outcome {{ color: #1c6b1c; }}
li.fail .outcome {{ color: #9b1c1c; }}
li.fail {{ color: #9b1c1c; }}
ul.checks, ul.changes, ul.commands, ul.warnings {{ margin: 0.2rem 0 0.4rem 1rem; padding: 0; }}
code {{ font-size: 0.85em; }}
.message {{ margin-top: 0.3rem; }}
.severe {{ font-size: 0.8rem; color: #555; }}
.stream {{ color: #555; }}
.meta {{ color: #555; }}
</style>
</head>
<body>
<h1>adarga hardening report</h1>
<p class="meta">run <code>{run_id}</code> &middot; profile <strong>{profile}</strong> &middot; started {started}{finished}</p>
<p class="meta">{mode_note}</p>
<p>Results: {pass} pass &middot; {fixed} fixed &middot; {failed} failed &middot; {skipped} skipped &middot; {errors} errors &middot; {planned} planned{warnings_note}</p>
<table>
<thead><tr><th>Rule</th><th>Title</th><th>Standard references</th><th>Result</th><th>Initial state (audit phase)</th><th>Changes (apply phase)</th><th>Final verification (verify phase)</th><th>Warnings (apply phase)</th></tr></thead>
<tbody>
{rows}</tbody>
</table>
</body>
</html>
"#,
        run_id = esc(&record.run_id),
        profile = esc(&record.profile),
        started = esc(&readable_date(&record.started_at)),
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
    render_run_with(record, format, TextReportOptions::default())
}

/// Render according to the requested format name and text options.
pub fn render_run_with(
    record: &RunRecord,
    format: &str,
    options: TextReportOptions,
) -> Result<String, ReportError> {
    match format {
        "text" => Ok(render_text_with(record, options)),
        "json" => render_json(record),
        "html" => render_html(record),
        other => Err(ReportError::UnknownFormat(other.to_string())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::journal::{CommandEvidence, FileBackup, ServiceOp};

    /// Whitespace-normalized text so assertions survive the 80-column
    /// wrapping (line lengths are asserted separately).
    fn flat(text: &str) -> String {
        text.split_whitespace().collect::<Vec<_>>().join(" ")
    }

    fn check(summary: &str, passed: bool, detail: &str) -> CheckEvidence {
        CheckEvidence {
            summary: summary.to_string(),
            passed,
            detail: detail.to_string(),
        }
    }

    fn rule(id: &str, severity: &str, status: RuleStatus, title: &str) -> RuleRecord {
        RuleRecord {
            id: id.to_string(),
            title: title.to_string(),
            severity: severity.to_string(),
            refs: crate::rule::Refs {
                ens: "op.exp.8".to_string(),
                cis: "some_cis_id".to_string(),
                ccn_stic: String::new(),
            },
            status,
            message: String::new(),
            checks: Vec::new(),
            post_checks: Vec::new(),
            files: Vec::new(),
            services: Vec::new(),
            commands: Vec::new(),
            warnings: Vec::new(),
            rollback_supported: true,
        }
    }

    fn sample() -> RunRecord {
        RunRecord {
            run_id: "20260214T101500Z-p42-1".to_string(),
            started_at: "2026-02-14T10:15:00Z".to_string(),
            finished_at: "2026-02-14T10:15:42Z".to_string(),
            profile: "base".to_string(),
            dry_run: false,
            rolled_back: false,
            rules: vec![
                {
                    let mut r = rule(
                        "banner.legal",
                        "low",
                        RuleStatus::Fixed,
                        "Legal banner <demo>",
                    );
                    r.message = "remediated and verified".to_string();
                    r.checks = vec![check(
                        "file contains: /etc/issue",
                        false,
                        "missing: Authorized uses only",
                    )];
                    r.post_checks = vec![check(
                        "file contains: /etc/issue",
                        true,
                        "all patterns present",
                    )];
                    r.files = vec![FileBackup {
                        path: "/etc/issue".to_string(),
                        existed: true,
                        content: Some("old\n".to_string()),
                        checksum: None,
                        content_protected: false,
                        mode: Some(0o644),
                        owner: Some("root".to_string()),
                        group: Some("root".to_string()),
                    }];
                    r.services = vec![ServiceOp {
                        name: "ssh".to_string(),
                        op: "reload".to_string(),
                        was_enabled: None,
                    }];
                    r.commands = vec![CommandEvidence {
                        argv: "systemctl reload ssh".to_string(),
                        exit_code: 0,
                        stdout_excerpt: String::new(),
                        stderr_excerpt: String::new(),
                    }];
                    r.warnings = vec!["freshclam reported: db current".to_string()];
                    r
                },
                rule("swap.audit", "low", RuleStatus::Pass, "Swap audit"),
            ],
        }
    }

    #[test]
    fn text_report_header_counts_and_findings() {
        let text = render_text(&sample());
        assert!(text.contains("adarga run report"));
        assert!(text.contains("Run:      20260214T101500Z-p42-1"));
        assert!(text.contains("Profile:  base"));
        assert!(text.contains("Started:  2026-02-14 10:15 UTC"));
        assert!(text.contains("2 rules: 1 pass, 1 fixed, 0 fail, 0 skip, 0 error, 0 planned"));
        let flat = flat(&text);
        assert!(
            flat.contains("1 fixed rule with warnings, counted once as fixed (not as failures)")
        );
        // FIXED with warnings is listed without double counting.
        assert!(text.contains("[FIXED] low  banner.legal — Legal banner <demo>"));
        assert!(text.contains("warning: freshclam reported: db current"));
        assert!(text.contains("next:    review the warning before relying on this result"));
        // References and detailed diagnostics stay out of the default text.
        assert!(!text.contains("ENS op.exp.8"));
        assert!(!text.contains("file contains: /etc/issue"));
        assert!(!text.contains('\u{1b}'));
    }

    #[test]
    fn text_report_condenses_validator_and_ufw_evidence_in_normal_view() {
        let mut record = sample();
        let mut sudo = rule(
            "sudo.policy",
            "high",
            RuleStatus::Failed,
            "sudo policy hardening",
        );
        sudo.message = "validation incompatible (exit 1): the host `visudo` validator (visudo-rs) rejects required settings: iolog_dir, log_input, log_output. The full policy was kept and the file was NOT installed. Next: reconcile the host `visudo` validator with the required sudoers Defaults, then re-run. Validator output: /tmp/adarga-state/runs/ID/validate/1.tmp:5:10: syntax error: unknown setting: 'log_input' Defaults log_input ^~~~~~~~~".to_string();
        let mut syntax = rule("ssh.hardening", "high", RuleStatus::Failed, "SSH hardening");
        syntax.message = "validation failed (exit 1): /tmp/adarga-state/runs/ID/validate/2.tmp:4:9: syntax error: unmatched ')' Defaults use_pty".to_string();
        let mut ufw = rule(
            "firewall.ufw",
            "high",
            RuleStatus::Failed,
            "Perimeter firewall (UFW)",
        );
        ufw.message = "verification failed: ufw policy: active, deny incoming, allow outgoing (firewall is inactive (Status: inactive))".to_string();
        record.rules = vec![sudo, syntax, ufw];

        let text = render_text(&record);
        let flat = flat(&text);
        assert!(flat.contains("validation incompatible: the host `visudo` validator (visudo-rs) rejects required settings: iolog_dir, log_input, log_output; the file was NOT installed"), "{text}");
        assert!(
            flat.contains("validation failed (exit 1): syntax error: unmatched ')'"),
            "{text}"
        );
        assert!(
            flat.contains("ufw policy check failed: firewall is inactive (Status: inactive)"),
            "{text}"
        );
        for hidden in [
            "Validator output",
            "/validate/",
            "Defaults log_input",
            "Defaults use_pty",
            "Next:",
            "ufw policy: active",
        ] {
            assert!(
                !text.contains(hidden),
                "normal text leaked `{hidden}`: {text}"
            );
        }
        for line in text.lines() {
            assert!(line.chars().count() <= TEXT_WIDTH, "line too long: {line}");
        }

        let verbose = render_text_with(&record, TextReportOptions { verbose: true });
        assert!(verbose.contains("Validator output"));
        assert!(verbose.contains("/validate/1.tmp"));
        assert!(verbose.contains("Defaults log_input"));
        assert!(verbose.contains("started 2026-02-14T10:15:00Z"));

        // The stored record and JSON keep the original raw evidence.
        let json = render_json(&record).unwrap();
        assert!(json.contains("Validator output: /tmp/adarga-state/runs/ID/validate/1.tmp"));
        assert!(render_html(&record)
            .unwrap()
            .contains("Validator output: /tmp/adarga-state/runs/ID/validate/1.tmp"));
    }

    #[test]
    fn text_report_verbose_includes_refs_and_evidence() {
        let mut record = sample();
        // Remove warnings so the FIXED rule is not listed as a finding, it
        // should still appear in verbose details.
        record.rules[0].warnings.clear();
        let text = render_text_with(&record, TextReportOptions { verbose: true });
        assert!(text.contains("Rule details (--verbose)"));
        assert!(text.contains("ENS op.exp.8"));
        assert!(text.contains("initial state:"));
        assert!(text.contains("final verification:"));
        assert!(text.contains("file contains: /etc/issue"));
        assert!(text.contains("systemctl reload ssh (exit 0)"));
    }

    #[test]
    fn text_report_lines_fit_80_columns() {
        let mut record = sample();
        record.rules[0].message = "x".repeat(300);
        record.rules[0].warnings = vec![
            "freshclam reported an error; ClamAV signature freshness was NOT verified by this run (this warning does not show whether signatures are up to date or stale)".to_string(),
            "y".repeat(200),
        ];
        for verbose in [false, true] {
            let text = render_text_with(&record, TextReportOptions { verbose });
            for line in text.lines() {
                assert!(
                    line.chars().count() <= TEXT_WIDTH,
                    "line exceeds 80 columns ({}): {line}",
                    line.chars().count()
                );
            }
        }
    }

    #[test]
    fn text_report_sanitizes_control_characters() {
        let mut record = sample();
        record.rules[0].title = "bad\u{1b}[31m title\nsecond".to_string();
        record.rules[0].warnings = vec!["warn\u{1b}]0;evil\u{7} text".to_string()];
        let text = render_text(&record);
        assert!(!text.contains('\u{1b}'));
        assert!(!text.contains('\u{7}'));
        assert!(text.contains("bad[31m title second"));
    }

    #[test]
    fn json_report_roundtrips() {
        let json = render_json(&sample()).unwrap();
        let parsed: RunRecord = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.run_id, sample().run_id);
        assert_eq!(parsed.rules[0].refs.ens, "op.exp.8");
        assert!(json.contains("\"status\": \"fixed\""));
        // Backup content is stripped from the report.
        assert!(!json.contains("old\\n"));
    }

    #[test]
    fn html_report_labels_phases_escapes_and_keeps_evidence_separate() {
        let html = render_html(&sample()).unwrap();
        assert!(html.contains("Legal banner &lt;demo&gt;"));
        assert!(html.contains("ENS op.exp.8, CIS some_cis_id"));
        assert!(html.contains("class=\"badge fixed\""));
        assert!(html.contains("Initial state (audit phase)"));
        assert!(html.contains("Changes (apply phase)"));
        assert!(html.contains("Final verification (verify phase)"));
        assert!(html.contains("Warnings (apply phase)"));
        assert!(html.contains("Results: 1 pass &middot; 1 fixed"));
        assert!(html.contains("1 fixed with warnings (counted once as fixed)"));
        // Within the fixed rule's row, the prior finding is under the
        // initial-state phase and the post-change evidence under the final
        // verification phase.
        let row_start = html.find("<tr class=\"fixed\">").unwrap();
        let row_end = html[row_start..].find("</tr>").unwrap() + row_start;
        let row = &html[row_start..row_end];
        let initial_pos = row.find("Initial state (audit phase)").unwrap();
        let verify_pos = row.find("Final verification (verify phase)").unwrap();
        let prior = row.find("missing: Authorized uses only").unwrap();
        let after = row.find("all patterns present").unwrap();
        assert!(initial_pos < prior && prior < verify_pos && verify_pos < after);
        // No unescaped script injection from message content.
        let mut evil = sample();
        evil.rules[0].title = "<script>alert(1)</script>".to_string();
        let evil_html = render_html(&evil).unwrap();
        assert!(!evil_html.contains("<script>alert"));
        assert!(evil_html.contains("&lt;script&gt;"));
    }

    #[test]
    fn html_report_never_infers_unrecorded_verification() {
        let mut record = sample();
        record.rules[1].status = RuleStatus::Failed;
        let html = render_html(&record).unwrap();
        // The failing rule has no post_checks: the phase says Not recorded
        // rather than implying verification passed.
        assert!(html.contains(
            "Final verification (verify phase)</div><p class=\"meta\">Not recorded.</p>"
        ));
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

    /// Synthetic four-rule run matching the diagnosed cases: UFW policy
    /// fail, sudo validator incompatibility fail, ClamAV fixed with a
    /// freshclam warning, and time sync skipped for an alternative
    /// verified provider. The text and HTML reports must tell each story
    /// without inventing causes or success.
    #[test]
    fn synthetic_four_rule_run_text_and_html() {
        let mut ufw = rule(
            "firewall.ufw",
            "high",
            RuleStatus::Failed,
            "Perimeter firewall (UFW)",
        );
        ufw.message = "verification failed: ufw policy: active, deny incoming, allow outgoing (firewall is inactive (Status: inactive))".to_string();
        ufw.checks = vec![
            check("package installed: ufw", true, "install ok installed"),
            check(
                "ufw policy: active, deny incoming, allow outgoing",
                false,
                "firewall is inactive (Status: inactive)",
            ),
        ];
        ufw.post_checks = ufw.checks.clone();

        let mut sudo = rule(
            "sudo.policy",
            "high",
            RuleStatus::Failed,
            "sudo policy hardening",
        );
        sudo.message = "validation incompatible (exit 1): the host `visudo` validator (visudo-rs) rejects required settings: log_input, log_output. The full policy was kept and the file was NOT installed. Next: reconcile the host `visudo` validator with the required sudoers Defaults, then re-run. Validator output: syntax error: unknown setting: 'log_input'".to_string();
        sudo.checks = vec![check(
            "file contains: /etc/sudoers.d/10-hardening",
            false,
            "file does not exist",
        )];
        sudo.post_checks = sudo.checks.clone();

        let mut clamav = rule(
            "clamav.daemon",
            "medium",
            RuleStatus::Fixed,
            "Antimalware (ClamAV daemon)",
        );
        clamav.message = "remediated and verified".to_string();
        clamav.checks = vec![
            check(
                "package installed: clamav-daemon",
                true,
                "install ok installed",
            ),
            check(
                "service active: clamav-daemon",
                false,
                "not active: unit not found (systemctl exit 4)",
            ),
        ];
        clamav.post_checks = vec![
            check(
                "package installed: clamav-daemon",
                true,
                "install ok installed",
            ),
            check("service active: clamav-daemon", true, "active"),
        ];
        clamav.commands = vec![
            CommandEvidence {
                argv: "freshclam".to_string(),
                exit_code: 2,
                stdout_excerpt: String::new(),
                stderr_excerpt: "ERROR: Problem with internal logger (UpdateLogFile = /var/log/clamav/freshclam.log)".to_string(),
            },
            CommandEvidence {
                argv: "freshclam".to_string(),
                exit_code: 2,
                stdout_excerpt: String::new(),
                stderr_excerpt: "ERROR: Failed to lock the log file /var/log/clamav/freshclam.log".to_string(),
            },
            CommandEvidence {
                argv: "clamscan --version".to_string(),
                exit_code: 0,
                stdout_excerpt: "ClamAV 1.4.3/27661/2026-02-14".to_string(),
                stderr_excerpt: String::new(),
            },
            CommandEvidence {
                argv: "clamdscan --version".to_string(),
                exit_code: 0,
                stdout_excerpt: "WARNING: VERSION command disabled in clamd, printing the local version\nClamAV 1.5.5".to_string(),
                stderr_excerpt: String::new(),
            },
        ];
        clamav.warnings = vec![
            "freshclam reported an error; ClamAV signature freshness was NOT verified by this run (this warning does not show whether signatures are up to date or stale): exit code 2: ERROR: Failed to lock the log file /var/log/clamav/freshclam.log".to_string(),
        ];

        let mut timesync = rule(
            "timesync.timesyncd",
            "medium",
            RuleStatus::Skipped,
            "Time synchronisation (systemd-timesyncd)",
        );
        timesync.message = "alternative NTP provider `chrony` is active and the clock is synchronised; the systemd-timesyncd-specific policy does not apply and no configuration was changed (provider detected: `chrony` active; synchronisation verified by `timedatectl show -p NTPSynchronized --value` = `yes`)".to_string();
        timesync.checks = vec![check(
            "external provider guard",
            true,
            "chrony active; clock synchronised",
        )];

        let record = RunRecord {
            run_id: "20260214T101500Z-p9000-1".to_string(),
            started_at: "2026-02-14T10:15:00Z".to_string(),
            finished_at: "2026-02-14T10:16:10Z".to_string(),
            profile: "base".to_string(),
            dry_run: false,
            rolled_back: false,
            rules: vec![ufw, sudo, clamav, timesync],
        };

        let text = render_text(&record);
        assert!(text.contains("4 rules: 0 pass, 1 fixed, 2 fail, 1 skip, 0 error, 0 planned"));
        // Findings ordered by severity then status then name: the two high
        // failures come before the medium fixed-with-warnings and the skip.
        let ufw_pos = text.find("[FAIL] high  firewall.ufw").unwrap();
        let sudo_pos = text.find("[FAIL] high  sudo.policy").unwrap();
        let clamav_pos = text.find("[FIXED] medium  clamav.daemon").unwrap();
        let timesync_pos = text.find("[SKIP] medium  timesync.timesyncd").unwrap();
        assert!(ufw_pos < sudo_pos && sudo_pos < clamav_pos && clamav_pos < timesync_pos);
        let flat_text = flat(&text);
        assert!(flat_text.contains("signature freshness was NOT verified"));
        assert!(flat_text.contains("visudo-rs) rejects required settings"));
        assert!(flat_text.contains("NOT installed"));
        assert!(flat_text
            .contains("alternative NTP provider `chrony` is active and the clock is synchronised"));
        // The skip is not a pass and no timesyncd success is claimed.
        assert!(!text.contains("[PASS] medium  timesync.timesyncd"));
        // Default text keeps references and long diagnostics out.
        assert!(!text.contains("ENS op.exp.8"));
        assert!(!text.contains("ClamAV 1.4.3/27661"));
        for line in text.lines() {
            assert!(line.chars().count() <= TEXT_WIDTH, "line too long: {line}");
        }

        let html = render_html(&record).unwrap();
        for phase in [
            "Initial state (audit phase)",
            "Changes (apply phase)",
            "Final verification (verify phase)",
            "Warnings (apply phase)",
        ] {
            assert!(html.contains(phase), "missing phase label: {phase}");
        }
        assert!(html.contains("signature freshness was NOT verified"));
        assert!(html.contains("not active: unit not found (systemctl exit 4)"));
        assert!(html.contains("passed</span> <code>service active: clamav-daemon</code> — active"));
        assert!(html.contains("alternative NTP provider `chrony` is active"));
        assert!(html.contains("visudo-rs"));
        let json = render_json(&record).unwrap();
        let reparsed: RunRecord = serde_json::from_str(&json).unwrap();
        assert_eq!(reparsed.rules.len(), 4);
        assert_eq!(reparsed.rules[2].status, RuleStatus::Fixed);
        assert_eq!(reparsed.rules[2].warnings.len(), 1);
    }

    /// Historical ClamAV manifest: fixed state, a prior finding, a
    /// RELOAD-disabled notice from the updater, a later freshclam logger
    /// error and a clamscan version. The report must keep the four
    /// evidence layers distinct and must not claim the download failed, a
    /// confirmed log block or the current host state.
    #[test]
    fn historical_clamav_evidence_layers_stay_distinct() {
        let mut clamav = rule(
            "clamav.daemon",
            "medium",
            RuleStatus::Fixed,
            "Antimalware (ClamAV daemon)",
        );
        clamav.message = "remediated and verified".to_string();
        clamav.checks = vec![
            check(
                "package installed: clamav-daemon",
                true,
                "install ok installed",
            ),
            check("service active: clamav-daemon", false, "not active"),
        ];
        clamav.post_checks = vec![
            check(
                "package installed: clamav-daemon",
                true,
                "install ok installed",
            ),
            check("service active: clamav-daemon", true, "active"),
        ];
        clamav.commands = vec![
            CommandEvidence {
                argv: "freshclam".to_string(),
                exit_code: 0,
                stdout_excerpt: "daily.cvd downloaded and validated; main.cvd validated; bytecode.cvd validated".to_string(),
                stderr_excerpt: "WARNING: RELOAD is disabled, clamd was not notified".to_string(),
            },
            CommandEvidence {
                argv: "freshclam".to_string(),
                exit_code: 2,
                stdout_excerpt: String::new(),
                stderr_excerpt: "ERROR: Problem with internal logger (UpdateLogFile = /var/log/clamav/freshclam.log)".to_string(),
            },
            CommandEvidence {
                argv: "freshclam".to_string(),
                exit_code: 2,
                stdout_excerpt: String::new(),
                stderr_excerpt: "ERROR: Failed to lock the log file /var/log/clamav/freshclam.log".to_string(),
            },
            CommandEvidence {
                argv: "clamscan --version".to_string(),
                exit_code: 0,
                stdout_excerpt: "ClamAV 1.4.3/27661/2026-02-14".to_string(),
                stderr_excerpt: String::new(),
            },
            CommandEvidence {
                argv: "clamdscan --version".to_string(),
                exit_code: 0,
                stdout_excerpt: "WARNING: VERSION command disabled in clamd, printing the local version\nClamAV 1.5.5".to_string(),
                stderr_excerpt: String::new(),
            },
        ];
        clamav.warnings = vec![
            "freshclam reported an error; ClamAV signature freshness was NOT verified by this run (this warning does not show whether signatures are up to date or stale): exit code 2: ERROR: Failed to lock the log file /var/log/clamav/freshclam.log".to_string(),
        ];
        let record = RunRecord {
            run_id: "20260214T101500Z-p9001-1".to_string(),
            started_at: "2026-02-14T10:15:00Z".to_string(),
            finished_at: "2026-02-14T10:16:00Z".to_string(),
            profile: "base".to_string(),
            dry_run: false,
            rolled_back: false,
            rules: vec![clamav],
        };
        let html = render_html(&record).unwrap();
        // Disk update evidence, notification notice, CLI versions and the
        // later logger failures are all present, in their own layers.
        assert!(html.contains("daily.cvd downloaded and validated"));
        assert!(html.contains("RELOAD is disabled, clamd was not notified"));
        assert!(html.contains("ClamAV 1.4.3/27661/2026-02-14"));
        assert!(html.contains("Problem with internal logger"));
        assert!(html.contains("Failed to lock the log file"));
        assert!(html.contains("VERSION command disabled in clamd, printing the local version"));
        assert!(html.contains("ClamAV 1.5.5"));
        assert!(html.contains("not active"));
        // Per-row phase separation: the prior finding sits under Initial
        // state; disk/notification/version command evidence sits under
        // Changes; the apply-phase warning (freshness NOT verified) and
        // the logger error sit under Warnings, after final verification.
        let row_start = html.find("<tr class=\"fixed\">").unwrap();
        let row_end = html[row_start..].find("</tr>").unwrap() + row_start;
        let row = &html[row_start..row_end];
        let initial_pos = row.find("Initial state (audit phase)").unwrap();
        let changes_pos = row.find("Changes (apply phase)").unwrap();
        let verify_pos = row.find("Final verification (verify phase)").unwrap();
        let warnings_pos = row.find("Warnings (apply phase)").unwrap();
        assert!(
            initial_pos < changes_pos && changes_pos < verify_pos && verify_pos < warnings_pos,
            "{row}"
        );
        let initial_cell = &row[initial_pos..changes_pos];
        let changes_cell = &row[changes_pos..verify_pos];
        let verify_cell = &row[verify_pos..warnings_pos];
        let warnings_cell = &row[warnings_pos..];
        // Prior finding is under Initial state, not under warnings.
        assert!(initial_cell.contains("not active"), "{row}");
        assert!(!verify_cell.contains("not active"), "{row}");
        // Disk update evidence, notification notice, CLI versions and the
        // command-level logger error are command evidence under Changes.
        for evidence in [
            "daily.cvd downloaded and validated",
            "RELOAD is disabled, clamd was not notified",
            "ClamAV 1.4.3/27661/2026-02-14",
            "VERSION command disabled in clamd, printing the local version",
            "ClamAV 1.5.5",
            "Failed to lock the log file",
        ] {
            assert!(
                changes_cell.contains(evidence),
                "missing `{evidence}` in changes cell: {row}"
            );
        }
        // Final verification only holds the post-apply checks.
        assert!(
            verify_cell.contains("service active: clamav-daemon"),
            "{row}"
        );
        assert!(!verify_cell.contains("NOT verified"), "{row}");
        // The apply warning (freshness NOT verified) and the logger error
        // text sit in the Warnings cell, never presented as verification.
        assert!(
            warnings_cell.contains("signature freshness was NOT verified"),
            "{row}"
        );
        assert!(
            warnings_cell.contains("Failed to lock the log file"),
            "{row}"
        );
        // The local clamdscan version is only command evidence: it is never
        // used as proof of loaded signatures, and no VERSION/RELOAD command
        // is enabled or compensated for.
        let lower = html.to_lowercase();
        for forbidden in [
            "log directory is blocked",
            "log file is blocked",
            "permission denied (confirmed)",
            "signatures were updated",
            "freshclam updated the signatures",
            "signatures are stale",
            "signatures are current",
            "download failed",
            "clamd loaded",
            "loaded signatures",
            "signatures loaded",
            "version command enabled",
            "reload command enabled",
        ] {
            assert!(
                !lower.contains(forbidden),
                "report must not claim `{forbidden}`"
            );
        }
        // The historical status is preserved: FIXED stays FIXED.
        assert!(html.contains("class=\"badge fixed\""));
        let text = render_text(&record);
        assert!(text.contains("[FIXED] medium  clamav.daemon"));
        let flat_text = flat(&text);
        assert!(flat_text.contains("signature freshness was NOT verified"));
        assert!(!flat_text.contains("signatures were updated"));
        assert!(!flat_text.contains("signatures are stale"));
        assert!(!flat_text.contains("signatures are current"));
        assert!(!flat_text.contains("loaded signatures"));
        // Default text keeps the detailed command evidence (including the
        // local-only clamdscan version) out until --verbose.
        assert!(!flat_text.contains("ClamAV 1.5.5"));
        let verbose = render_text_with(&record, TextReportOptions { verbose: true });
        let flat_verbose = flat(&verbose);
        assert!(flat_verbose.contains("ClamAV 1.5.5"));
        assert!(
            flat_verbose.contains("VERSION command disabled in clamd, printing the local version")
        );
        assert!(flat_verbose.contains("signature freshness was NOT verified"));
    }
}
