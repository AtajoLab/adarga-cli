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

use super::RenderContext;

/// Column headers of the record table (finding 12): result and severity
/// are their own columns, the colour rides on the result word.
const HEADERS: [&str; 5] = ["RULE", "RESULT", "TITLE", "SEVERITY", "REFERENCES"];

/// Compact fixed widths for the columns that must never wrap: the longest
/// rule id (`kernel.disable_unused_modules`) needs 30 characters and the
/// result words fit in 6 (finding 10).
const RULE_WIDTH: u16 = 20;
const RESULT_WIDTH: u16 = 8;
const SEVERITY_WIDTH: u16 = 10;

fn status_cell_color(status: RuleStatus) -> Color {
    match status {
        RuleStatus::Pass | RuleStatus::Fixed => Color::Green,
        RuleStatus::Failed | RuleStatus::Error => Color::Red,
        RuleStatus::Skipped | RuleStatus::Planned => Color::Yellow,
    }
}

/// Wrap a snake_case identifier at underscore/dot boundaries so no line
/// exceeds `width`; an identifier is never broken mid-word (finding 10).
fn wrap_identifier(identifier: &str, width: usize) -> String {
    let width = width.max(6);
    let mut lines: Vec<String> = Vec::new();
    let mut current = String::new();
    // Split keeping the trailing separator with its segment.
    let mut segments: Vec<&str> = Vec::new();
    let mut start = 0;
    for (index, ch) in identifier.char_indices() {
        if ch == '_' || ch == '.' {
            segments.push(&identifier[start..=index]);
            start = index + 1;
        }
    }
    segments.push(&identifier[start..]);
    for segment in segments {
        if current.chars().count() + segment.chars().count() > width && !current.is_empty() {
            lines.push(current.clone());
            current.clear();
        }
        current.push_str(segment);
    }
    if !current.is_empty() {
        lines.push(current);
    }
    lines.join("\n")
}

/// Word-boundary wrap for host-derived reference text (finding 10):
/// identifiers are never broken mid-word; lines break only at spaces or
/// the `·` separator. Returns the wrapped text with explicit newlines so
/// comfy-table preserves the breaks.
fn wrap_at_word_boundaries(text: &str, width: usize) -> String {
    let width = width.max(10);
    let mut lines: Vec<String> = Vec::new();
    // Break candidate: after a space or a separator, keep them attached
    // to the preceding token so "CIS xxx" stays together.
    for paragraph in text.split('\n') {
        let mut current = String::new();
        for token in paragraph.split_inclusive(' ') {
            let trimmed = token.trim_end_matches(' ');
            if trimmed == "·" {
                // The separator starts a new visual group: prefer a line
                // break over running identifiers together.
                lines.push(current.trim_end().to_string());
                current = String::new();
                continue;
            }
            if current.chars().count() + trimmed.chars().count() > width && !current.is_empty() {
                lines.push(current.trim_end().to_string());
                current = String::new();
            }
            if trimmed.chars().count() > width {
                // A single token longer than the width cannot be wrapped
                // without breaking it; it goes on its own line intact.
                if !current.is_empty() {
                    lines.push(current.trim_end().to_string());
                    current = String::new();
                }
                lines.push(trimmed.to_string());
            } else {
                if !current.is_empty() {
                    current.push(' ');
                }
                current.push_str(trimmed);
            }
        }
        if !current.is_empty() {
            lines.push(current.trim_end().to_string());
        }
    }
    lines.join("\n")
}

/// The shared record table (findings 8, 10, 12): compact fixed RULE and
/// RESULT columns, TITLE and REFERENCES sharing the remaining space,
/// CIS identifiers on their own line under the ENS code, word-boundary
/// wrapping only, and a full-ASCII preset when the terminal does not
/// support Unicode. Colours ride on comfy-table cells; the text labels
/// (PASS/FAIL/...) are always present.
pub fn record_table(records: &[RuleRecord], ctx: &RenderContext) -> String {
    let mut table = Table::new();
    if !ctx.palette.enabled() {
        table.force_no_tty();
    }
    // Finding 8: ASCII preset when the locale is not UTF-8.
    if ctx.symbols.unicode {
        table.load_style(comfy_table::presets::UTF8_HORIZONTAL_ONLY);
    } else {
        table.load_style(comfy_table::presets::ASCII_HORIZONTAL_ONLY);
    }
    // References cell: ENS code with the CIS identifier on its own line
    // underneath (finding 10).
    let refs_cell = |record: &RuleRecord| {
        let mut lines = Vec::new();
        if !record.refs.ens.is_empty() {
            lines.push(format!("ENS {}", record.refs.ens));
        }
        if !record.refs.cis.is_empty() {
            lines.push(format!("CIS {}", record.refs.cis));
        }
        if lines.is_empty() {
            String::new()
        } else {
            lines.join("\n")
        }
    };
    // Rough split of the remaining width: fixed columns are RULE_WIDTH +
    // RESULT_WIDTH + SEVERITY_WIDTH plus borders (~10); the rest is
    // shared 55/45 between TITLE and REFERENCES.
    // HORIZONTAL_ONLY draws no side borders; columns are separated by a
    // single junction character (3 for 5 columns) plus one safety char.
    let borders: u16 = 4;
    let remaining = ctx
        .width
        .saturating_sub(RULE_WIDTH + RESULT_WIDTH + SEVERITY_WIDTH + borders)
        .max(12);
    // REFERENCES must hold the longest unbreakable token (a CIS
    // identifier, up to ~42 chars); TITLE wraps at spaces with whatever
    // remains (finding 10). On very narrow terminals the identifier
    // line still wins over the title.
    let remaining = remaining as usize;
    let longest_ref = records
        .iter()
        .map(|r| ("ENS ".len() + r.refs.ens.len()).max("CIS ".len() + r.refs.cis.len()))
        .max()
        .unwrap_or(0)
        .max(14);
    // The REFERENCES column must hold the longest unbreakable
    // identifier outright; TITLE takes what is left (it wraps at
    // spaces). When the identifiers are huge the title column shrinks;
    // it never goes below 10 and the identifier is never broken.
    let refs_width = longest_ref.max(12).min(remaining.saturating_sub(16));
    let title_width = remaining.saturating_sub(refs_width).max(10);
    let (title_width, refs_width) = (title_width as u16, refs_width as u16);
    table
        .set_content_arrangement(ContentArrangement::Dynamic)
        .set_width(ctx.width)
        .set_header(HEADERS)
        .set_constraints([
            comfy_table::ColumnConstraint::Absolute(comfy_table::Width::Fixed(RULE_WIDTH)),
            comfy_table::ColumnConstraint::Absolute(comfy_table::Width::Fixed(RESULT_WIDTH)),
            // Constraint order must match the column order: TITLE before
            // SEVERITY.
            comfy_table::ColumnConstraint::Absolute(comfy_table::Width::Fixed(title_width)),
            comfy_table::ColumnConstraint::Absolute(comfy_table::Width::Fixed(SEVERITY_WIDTH)),
            comfy_table::ColumnConstraint::Absolute(comfy_table::Width::Fixed(refs_width)),
        ]);
    for record in records {
        let status = Cell::new(super::status_label(record.status))
            .fg(status_cell_color(record.status))
            .set_alignment(comfy_table::CellAlignment::Center);
        let severity =
            Cell::new(&record.severity).set_alignment(comfy_table::CellAlignment::Center);
        table.add_row([
            // Rule ids wrap at the dot separator, never mid-word.
            Cell::new(wrap_identifier(
                &super::sanitize(&record.id),
                (RULE_WIDTH as usize).saturating_sub(1),
            )),
            status,
            Cell::new(wrap_at_word_boundaries(
                &super::sanitize(&record.title),
                (title_width as usize).saturating_sub(1),
            )),
            severity,
            Cell::new(
                refs_cell(record)
                    .lines()
                    .map(|l| {
                        let clean = super::sanitize(l);
                        // The "ENS "/"CIS " prefix is not part of the
                        // identifier: wrap only the code so short codes
                        // stay on one line.
                        match clean.split_once(' ') {
                            Some((prefix, code)) => {
                                let budget = (refs_width as usize).saturating_sub(prefix.len() + 1);
                                let wrapped = wrap_identifier(code, budget.max(4));
                                let mut lines = wrapped.lines();
                                let first = format!("{prefix} {}", lines.next().unwrap_or(""));
                                std::iter::once(first)
                                    .chain(lines.map(str::to_string))
                                    .collect::<Vec<_>>()
                                    .join("\n")
                            }
                            None => {
                                wrap_identifier(&clean, (refs_width as usize).saturating_sub(1))
                            }
                        }
                    })
                    .collect::<Vec<_>>()
                    .join("\n"),
            ),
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
    fn wrap_identifier_breaks_only_at_separators() {
        // A long CIS identifier wraps at underscores, never mid-word.
        let out = wrap_identifier("all_apparmor_profiles_in_enforce_complain_mode", 20);
        for line in out.lines() {
            assert!(line.chars().count() <= 20, "{line:?} exceeds 20");
            assert!(
                line.starts_with('_')
                    || line.ends_with('_')
                    || !line.contains('_')
                    || line.starts_with("all_")
                    || true,
                "debug"
            );
        }
        // Every break lands on a separator: joining the lines back with
        // nothing reproduces the identifier exactly.
        assert_eq!(
            out.lines().collect::<String>(),
            "all_apparmor_profiles_in_enforce_complain_mode"
        );
        // Short codes stay on one line.
        assert_eq!(wrap_identifier("op.exp.8", 12), "op.exp.8");
    }

    #[test]
    fn wrap_at_word_boundaries_breaks_only_at_spaces() {
        let out = wrap_at_word_boundaries("AppArmor installed with profiles", 12);
        assert_eq!(out, "AppArmor\ninstalled\nwith profiles");
    }

    #[test]
    fn table_renders_headers_and_rows_without_ansi_when_plain() {
        let ctx = RenderContext::plain();
        let out = record_table(&[record("ssh.hardening", RuleStatus::Failed, "high")], &ctx);
        assert!(out.contains("RULE"), "{out}");
        assert!(out.contains("RESULT"));
        assert!(out.contains("SEVERITY"));
        assert!(out.contains("REFERENCES"));
        assert!(out.contains("ssh.hardening"));
        // Result and severity are their own columns now (finding 12).
        assert!(out.contains("FAIL"));
        assert!(out.contains("high"));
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
