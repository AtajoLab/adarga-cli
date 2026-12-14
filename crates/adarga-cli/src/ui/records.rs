// SPDX-License-Identifier: Apache-2.0
//! Record tables and summary lines shared by `audit`, `apply`, `verify`
//! and `rollback`: one visual language for rule results.
//!
//! The functions here are pure: they take records plus a
//! [RenderContext](super::RenderContext) and return a string. Rendering is
//! deterministic under `Palette::plain()`, which the table tests assert
//! on.

use adarga_core::{RuleRecord, RuleStatus, StatusCounts};
use comfy_table::{Cell, Color, ContentArrangement, Table};

use super::{refs_short, RenderContext};

/// Column headers of the record table. Severity shares the result column
/// (`FAIL · high`) so the table fits an 80-column terminal.
const HEADERS: [&str; 4] = ["RULE", "RESULT", "TITLE", "REFERENCES"];

/// Fixed widths for the columns that must never wrap: the longest rule
/// id (`kernel.disable_unused_modules`) needs 30 characters, the longest
/// result+severity cell (`ERROR · medium`) 13.
const RULE_WIDTH: u16 = 31;
const RESULT_WIDTH: u16 = 15;

fn status_cell_color(status: RuleStatus) -> Color {
    match status {
        RuleStatus::Pass | RuleStatus::Fixed => Color::Green,
        RuleStatus::Failed | RuleStatus::Error => Color::Red,
        RuleStatus::Skipped | RuleStatus::Planned => Color::Yellow,
    }
}

/// The shared record table. Colours ride on comfy-table cells; the text
/// labels (PASS/FAIL/...) are always present.
pub fn record_table(records: &[RuleRecord], ctx: &RenderContext) -> String {
    let mut table = Table::new();
    if !ctx.palette.enabled() {
        table.force_no_tty();
    }
    table
        .set_content_arrangement(ContentArrangement::Dynamic)
        .set_width(ctx.width)
        .load_style(comfy_table::presets::UTF8_HORIZONTAL_ONLY)
        .set_header(HEADERS)
        .set_constraints([
            comfy_table::ColumnConstraint::Absolute(comfy_table::Width::Fixed(RULE_WIDTH)),
            comfy_table::ColumnConstraint::Absolute(comfy_table::Width::Fixed(RESULT_WIDTH)),
        ]);
    for record in records {
        let result = format!(
            "{} - {}",
            super::status_label(record.status),
            record.severity
        );
        let status = Cell::new(result)
            .fg(status_cell_color(record.status))
            .set_alignment(comfy_table::CellAlignment::Center);
        table.add_row([
            Cell::new(super::sanitize(&record.id)),
            status,
            Cell::new(super::sanitize(&record.title)),
            Cell::new(super::sanitize(&refs_short(&record.refs))),
        ]);
    }
    table.trim_fmt()
}

/// One-line status summary with consistent, friendly wording (S20):
/// an attention headline followed by the per-status breakdown.
pub fn status_summary_line(counts: &StatusCounts, ctx: &RenderContext) -> String {
    let p = &ctx.palette;
    let sym = ctx.symbols;
    let total = counts.pass + counts.fixed + counts.failed + counts.skipped + counts.error;
    let attention = counts.failed + counts.error;
    let mut parts = Vec::new();
    if counts.pass > 0 {
        parts.push(p.good(format!("{} {} pass", sym.ok(), counts.pass)));
    }
    if counts.fixed > 0 {
        parts.push(p.good(format!("{} {} fixed", sym.ok(), counts.fixed)));
    }
    if counts.failed > 0 {
        parts.push(p.bad(format!("{} {} fail", sym.bad(), counts.failed)));
    }
    if counts.error > 0 {
        parts.push(p.bad(format!("{} {} error", sym.bad(), counts.error)));
    }
    if counts.skipped > 0 {
        parts.push(p.warn(format!("{} {} skipped", sym.warn(), counts.skipped)));
    }
    if counts.planned > 0 {
        parts.push(p.warn(format!("{} {} planned", sym.pointer(), counts.planned)));
    }
    let breakdown = if parts.is_empty() {
        p.dim("no rules").to_string()
    } else {
        parts.join(p.dim(format!(" {} ", sym.dot())).as_str())
    };
    let headline = if total == 0 {
        p.dim("no rules to check").to_string()
    } else if attention > 0 {
        p.bad(format!(
            "{} {attention} of {total} rules need attention",
            sym.bad()
        ))
    } else if counts.skipped > 0 {
        p.warn(format!(
            "{} no failures — {} of {total} rules skipped",
            sym.warn(),
            counts.skipped
        ))
    } else {
        p.good(format!("{} all {total} rules look good", sym.ok()))
    };
    format!(
        "{} {}{} {}",
        p.heading("Summary:"),
        headline,
        p.dim(format!(" {} ", sym.dot())),
        breakdown
    )
}

/// The exact command that fixes what failed, honouring the profile and a
/// possible `--only` restriction.
pub fn fix_hint(
    records: &[RuleRecord],
    profile: &str,
    only: &[String],
    ctx: &RenderContext,
) -> String {
    let failed: Vec<&str> = records
        .iter()
        .filter(|r| matches!(r.status, RuleStatus::Failed | RuleStatus::Error))
        .map(|r| r.id.as_str())
        .collect();
    if failed.is_empty() {
        return String::new();
    }
    let p = &ctx.palette;
    let mut lines = Vec::new();
    let cmd = if only.is_empty() {
        format!(
            "adarga apply --profile {profile} --only {}",
            failed.join(" ")
        )
    } else {
        format!("adarga apply --profile {profile} --only {}", only.join(" "))
    };
    // Keep the hint readable: when the command would run long, point at
    // the interactive flow instead of an oversized command line.
    let cmd = if cmd.chars().count() > 70 {
        format!("adarga apply --profile {profile}")
    } else {
        cmd
    };
    lines.push(format!("{} {}", p.heading("Next step:"), p.accent(cmd)));
    lines.push(p.dim("Preview the changes first with `adarga apply --dry-run`."));
    lines.join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ui::RenderContext;

    fn record(id: &str, status: RuleStatus, severity: &str) -> RuleRecord {
        RuleRecord {
            id: id.to_string(),
            title: format!("Title of {id}"),
            severity: severity.to_string(),
            refs: adarga_core::Refs {
                ens: "op.exp.8".to_string(),
                cis: String::new(),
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

    fn counts() -> StatusCounts {
        StatusCounts {
            pass: 2,
            fixed: 0,
            failed: 1,
            skipped: 0,
            error: 0,
            planned: 0,
        }
    }

    #[test]
    fn table_renders_headers_and_rows_without_ansi_when_plain() {
        let ctx = RenderContext::plain();
        let out = record_table(&[record("ssh.hardening", RuleStatus::Failed, "high")], &ctx);
        assert!(out.contains("RULE"), "{out}");
        assert!(out.contains("RESULT"));
        assert!(out.contains("REFERENCES"));
        assert!(out.contains("ssh.hardening"));
        assert!(out.contains("FAIL - high"));
        assert!(out.contains("ENS op.exp.8"));
        assert!(
            !out.contains('\u{1b}'),
            "plain output must have no ANSI: {out}"
        );
    }

    #[test]
    fn table_wraps_to_context_width() {
        let ctx = RenderContext::with_width(crate::ui::Palette::plain(), 80);
        let out = record_table(
            &[
                record("updates.unattended_security", RuleStatus::Pass, "low"),
                record("permissions.identity_files", RuleStatus::Failed, "medium"),
            ],
            &ctx,
        );
        for line in out.lines() {
            let visible = strip_ansi(line);
            assert!(
                visible.chars().count() <= 80,
                "line exceeds 80 columns: {visible:?}"
            );
        }
    }

    fn strip_ansi(line: &str) -> String {
        let mut out = String::new();
        let mut chars = line.chars();
        while let Some(c) = chars.next() {
            if c == '\u{1b}' {
                for c in chars.by_ref() {
                    if c == 'm' {
                        break;
                    }
                }
            } else {
                out.push(c);
            }
        }
        out
    }

    #[test]
    fn summary_line_lists_all_non_zero_counts() {
        let ctx = RenderContext::plain();
        let line = status_summary_line(&counts(), &ctx);
        assert!(line.contains("Summary:"), "{line}");
        assert!(line.contains("2 pass"));
        assert!(line.contains("1 fail"));
        assert!(!line.contains("skipped"));
    }

    #[test]
    fn summary_line_is_empty_for_no_rules() {
        let ctx = RenderContext::plain();
        let line = status_summary_line(
            &StatusCounts {
                pass: 0,
                fixed: 0,
                failed: 0,
                skipped: 0,
                error: 0,
                planned: 0,
            },
            &ctx,
        );
        assert!(line.contains("no rules"), "{line}");
    }

    #[test]
    fn fix_hint_names_the_failed_rule_ids() {
        let ctx = RenderContext::plain();
        let out = fix_hint(
            &[record("ssh.hardening", RuleStatus::Failed, "high")],
            "base",
            &[],
            &ctx,
        );
        assert!(
            out.contains("adarga apply --profile base --only ssh.hardening"),
            "{out}"
        );
        assert!(out.contains("--dry-run"));
    }

    #[test]
    fn fix_hint_is_empty_when_everything_passed() {
        let ctx = RenderContext::plain();
        let out = fix_hint(
            &[record("ssh.hardening", RuleStatus::Pass, "high")],
            "base",
            &[],
            &ctx,
        );
        assert!(out.is_empty());
    }
}
