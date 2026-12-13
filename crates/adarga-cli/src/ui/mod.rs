// SPDX-License-Identifier: Apache-2.0
//! Shared terminal-UI policy: colour detection, status labels and the
//! render context every plain-output view shares.
//!
//! Rules enforced here (see the terminal-ux feature):
//! - colour only when stdout is a TTY and `NO_COLOR` is unset or empty;
//! - text labels always carry the meaning (colour is never the only
//!   signal);
//! - plain output fits an 80-column terminal when piped.

use std::io::IsTerminal;

use adarga_core::RuleStatus;
use owo_colors::OwoColorize;

pub mod records;
pub mod views;

/// Honours <https://no-color.org/>: any non-empty `NO_COLOR` disables
/// colour.
pub fn no_color_requested() -> bool {
    std::env::var_os("NO_COLOR").is_some_and(|value| !value.is_empty())
}

/// Colour decision shared by every view. Constructed once per run and
/// passed by reference; deterministic `plain()`/`colored()` variants keep
/// the views unit-testable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Palette {
    color: bool,
}

impl Palette {
    /// Decide from the real stdout: colour only on a TTY without
    /// `NO_COLOR`.
    pub fn detect() -> Self {
        Self {
            color: std::io::stdout().is_terminal() && !no_color_requested(),
        }
    }

    /// Force colour off (tests, non-TTY).
    pub fn plain() -> Self {
        Self { color: false }
    }

    /// Force colour on (tests that assert on ANSI codes).
    pub fn colored() -> Self {
        Self { color: true }
    }

    pub fn enabled(&self) -> bool {
        self.color
    }

    fn paint(&self, text: &str, style: impl FnOnce(&str) -> String) -> String {
        if self.color {
            style(text)
        } else {
            text.to_string()
        }
    }

    fn styled(&self, text: impl AsRef<str>, style: impl FnOnce(&str) -> String) -> String {
        self.paint(text.as_ref(), style)
    }

    /// Table and section headings.
    pub fn heading(&self, text: impl AsRef<str>) -> String {
        self.styled(text, |t| t.bold().to_string())
    }

    /// De-emphasised text (hints, footnotes).
    pub fn dim(&self, text: impl AsRef<str>) -> String {
        self.styled(text, |t| t.dimmed().to_string())
    }

    /// Positive outcomes (PASS, FIXED, success summaries).
    pub fn good(&self, text: impl AsRef<str>) -> String {
        self.styled(text, |t| t.green().bold().to_string())
    }

    /// Failures and errors.
    pub fn bad(&self, text: impl AsRef<str>) -> String {
        self.styled(text, |t| t.red().bold().to_string())
    }

    /// Warnings, skipped rules, partial restores.
    pub fn warn(&self, text: impl AsRef<str>) -> String {
        self.styled(text, |t| t.yellow().to_string())
    }

    /// Info accents (command hints).
    pub fn accent(&self, text: impl AsRef<str>) -> String {
        self.styled(text, |t| t.cyan().to_string())
    }

    /// One-letter-free status label: always text, colour only reinforces.
    pub fn status(&self, status: RuleStatus) -> String {
        let label = status_label(status);
        match status {
            RuleStatus::Pass | RuleStatus::Fixed => self.good(label),
            RuleStatus::Failed | RuleStatus::Error => self.bad(label),
            RuleStatus::Skipped | RuleStatus::Planned => self.warn(label),
        }
    }

    /// Severity label with colour reinforcement.
    pub fn severity(&self, severity: &str) -> String {
        match severity {
            "high" => self.paint("high", |t| t.red().to_string()),
            "medium" => self.paint("medium", |t| t.yellow().to_string()),
            "low" => self.paint("low", |t| t.blue().to_string()),
            other => other.to_string(),
        }
    }
}

/// Text-only status label shared by every view (colour never the only
/// signal).
pub fn status_label(status: RuleStatus) -> &'static str {
    match status {
        RuleStatus::Pass => "PASS",
        RuleStatus::Fixed => "FIXED",
        RuleStatus::Failed => "FAIL",
        RuleStatus::Skipped => "SKIP",
        RuleStatus::Error => "ERROR",
        RuleStatus::Planned => "PLAN",
    }
}

/// Everything a plain view needs: target width and the colour palette.
#[derive(Debug, Clone, Copy)]
pub struct RenderContext {
    pub palette: Palette,
    /// Maximum line width the views may use; 80 when piped so scripts and
    /// `cat`ed logs stay readable.
    pub width: u16,
}

/// Conservative default width when the terminal size cannot be queried.
pub const FALLBACK_WIDTH: u16 = 80;
/// Never render wider than this even on very large terminals: keeps the
/// tables dense and reviewable.
pub const MAX_WIDTH: u16 = 100;

impl RenderContext {
    /// Detect from the real terminal: width from crossterm on a TTY,
    /// 80 columns otherwise.
    pub fn detect() -> Self {
        let palette = Palette::detect();
        let width = if palette.enabled() {
            crossterm::terminal::size()
                .map(|(w, _)| w.min(MAX_WIDTH))
                .unwrap_or(FALLBACK_WIDTH)
        } else {
            FALLBACK_WIDTH
        };
        Self { palette, width }
    }

    pub fn plain() -> Self {
        Self {
            palette: Palette::plain(),
            width: FALLBACK_WIDTH,
        }
    }

    pub fn with_width(palette: Palette, width: u16) -> Self {
        Self {
            palette,
            width: width.clamp(40, MAX_WIDTH),
        }
    }
}

/// Short standards-reference string for table cells: ENS and CIS codes
/// only; the long CCN-STIC text belongs to `rules show` and the panel.
pub fn refs_short(refs: &adarga_core::Refs) -> String {
    let mut parts = Vec::new();
    if !refs.ens.is_empty() {
        parts.push(format!("ENS {}", refs.ens));
    }
    if !refs.cis.is_empty() {
        parts.push(format!("CIS {}", refs.cis));
    }
    parts.join(" · ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_palette_never_emits_ansi() {
        let p = Palette::plain();
        for text in ["PASS", "FAIL", "high", "hint"] {
            assert!(!p.good(text).contains('\u{1b}'), "{}", p.good(text));
            assert!(!p.bad(text).contains('\u{1b}'));
            assert!(!p.status(RuleStatus::Failed).contains('\u{1b}'));
        }
    }

    #[test]
    fn colored_palette_emits_ansi() {
        let p = Palette::colored();
        assert!(p.good("PASS").contains('\u{1b}'));
        assert!(p.bad("FAIL").contains('\u{1b}'));
        assert!(p.warn("SKIP").contains('\u{1b}'));
        assert!(p.status(RuleStatus::Pass).contains("PASS"));
    }

    #[test]
    fn status_labels_are_text_first() {
        assert_eq!(status_label(RuleStatus::Pass), "PASS");
        assert_eq!(status_label(RuleStatus::Fixed), "FIXED");
        assert_eq!(status_label(RuleStatus::Failed), "FAIL");
        assert_eq!(status_label(RuleStatus::Skipped), "SKIP");
        assert_eq!(status_label(RuleStatus::Error), "ERROR");
        assert_eq!(status_label(RuleStatus::Planned), "PLAN");
        let p = Palette::plain();
        assert_eq!(p.status(RuleStatus::Failed), "FAIL");
    }

    #[test]
    fn severity_colour_depends_on_level() {
        let p = Palette::colored();
        assert!(p.severity("high").contains('\u{1b}'));
        assert!(p.severity("medium").contains('\u{1b}'));
        assert!(p.severity("low").contains('\u{1b}'));
        let plain = Palette::plain();
        assert_eq!(plain.severity("high"), "high");
        assert_eq!(plain.severity("unknown"), "unknown");
    }

    #[test]
    fn refs_short_combines_codes() {
        let refs = adarga_core::Refs {
            ens: "op.exp.8".to_string(),
            cis: "sshd_disable_root_login".to_string(),
            ccn_stic: "CCN-STIC 610-25 Anexo C.3.1".to_string(),
        };
        assert_eq!(
            refs_short(&refs),
            "ENS op.exp.8 · CIS sshd_disable_root_login"
        );
        assert_eq!(refs_short(&adarga_core::Refs::default()), "");
    }

    #[test]
    fn context_width_is_bounded() {
        let ctx = RenderContext::with_width(Palette::plain(), 200);
        assert_eq!(ctx.width, MAX_WIDTH);
        let ctx = RenderContext::with_width(Palette::plain(), 10);
        assert_eq!(ctx.width, 40);
    }
}
