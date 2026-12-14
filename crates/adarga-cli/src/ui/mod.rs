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

/// How much colour the terminal supports; degrades gracefully (S22).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ColourSupport {
    TrueColour,
    TwoFiftySix,
    None,
}

impl ColourSupport {
    /// Detect from the environment: `NO_COLOR` wins, then
    /// `supports-color`'s stdout probe.
    pub fn detect() -> Self {
        if no_color_requested() {
            return ColourSupport::None;
        }
        match supports_color::on(supports_color::Stream::Stdout) {
            Some(level) if level.has_16m => ColourSupport::TrueColour,
            Some(level) if level.has_basic => ColourSupport::TwoFiftySix,
            _ => ColourSupport::None,
        }
    }
}

/// Terminal symbols with an ASCII fallback (S20): the marker set is
/// limited to glyphs that render in any UTF-8 terminal; `plain`
/// variants cover non-UTF-8 locales.
#[derive(Debug, Clone, Copy)]
pub struct Symbols {
    pub unicode: bool,
}

impl Symbols {
    /// Detect from the environment: non-UTF-8 locales get ASCII.
    pub fn detect() -> Self {
        let unicode = std::env::var("LANG")
            .map(|l| l.to_lowercase().contains("utf-8") || l.to_lowercase().contains("utf8"))
            .unwrap_or(true)
            && std::env::var("LC_ALL")
                .map(|l| l.is_empty() || l.to_lowercase().contains("utf"))
                .unwrap_or(true);
        Self { unicode }
    }

    /// Deterministic ASCII symbols for tests.
    #[cfg(test)]
    pub fn plain() -> Self {
        Self { unicode: false }
    }

    /// Success marker: check or plus.
    pub fn ok(&self) -> &'static str {
        if self.unicode {
            "✔"
        } else {
            "+"
        }
    }

    /// Failure marker: cross or x.
    pub fn bad(&self) -> &'static str {
        if self.unicode {
            "✖"
        } else {
            "x"
        }
    }

    /// Warning marker: exclamation (safe in every terminal).
    pub fn warn(&self) -> &'static str {
        "!"
    }

    /// Bullet / pointer: › or >.
    pub fn pointer(&self) -> &'static str {
        if self.unicode {
            "›"
        } else {
            ">"
        }
    }

    /// Neutral dot separator: · or |.
    pub fn dot(&self) -> &'static str {
        if self.unicode {
            "·"
        } else {
            "|"
        }
    }
}

pub mod records;
pub mod views;

/// Strip ASCII control characters (0x00-0x1F and 0x7F, including ESC,
/// newline and tab) from host-derived strings before they are printed or
/// rendered. Rule titles, messages, doctor values and run metadata come
/// from the system; a hostile or accidental control sequence must never
/// reach the terminal, in plain output or in the panel (finding 6).
/// Returns the text with control characters removed; characters that
/// only affect spacing collapse to a space.
pub fn sanitize(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            '\u{7F}' => {}
            c if (c as u32) < 0x20 => {
                if c == '\t' {
                    out.push(' ');
                }
                // Other control characters (including ESC and \n) are
                // dropped entirely; multi-line host text is joined into
                // one line by callers that need line breaks explicitly.
            }
            c => out.push(c),
        }
    }
    out
}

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
    /// `NO_COLOR`. The level itself (truecolour / 256 / none, S22) is
    /// exposed through [ColourSupport]; the plain palette uses the
    /// standard 16 ANSI colours, which every level renders.
    pub fn detect() -> Self {
        Self {
            color: std::io::stdout().is_terminal()
                && ColourSupport::detect() != ColourSupport::None,
        }
    }

    /// Force colour off (tests, non-TTY).
    #[cfg(test)]
    pub(crate) fn plain() -> Self {
        Self { color: false }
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

/// Everything a plain view needs: target width, the colour palette and
/// the symbol set.
#[derive(Debug, Clone, Copy)]
pub struct RenderContext {
    pub palette: Palette,
    pub symbols: Symbols,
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
        if !palette.enabled() {
            // Piped: no colours and the 80-column width, but the symbol
            // set still follows the locale (UTF-8 pipes render fine).
            return Self {
                palette,
                symbols: Symbols::detect(),
                width: FALLBACK_WIDTH,
            };
        }
        let width = crossterm::terminal::size()
            .map(|(w, _)| w.min(MAX_WIDTH))
            .unwrap_or(FALLBACK_WIDTH);
        Self {
            palette,
            symbols: Symbols::detect(),
            width: width.clamp(40, MAX_WIDTH),
        }
    }

    #[cfg(test)]
    pub(crate) fn plain() -> Self {
        Self {
            palette: Palette::plain(),
            symbols: Symbols::plain(),
            width: FALLBACK_WIDTH,
        }
    }

    #[cfg(test)]
    pub(crate) fn with_width(palette: Palette, width: u16) -> Self {
        Self {
            palette,
            symbols: Symbols::detect(),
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
        let p = Palette { color: true };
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
        let p = Palette { color: true };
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
    fn sanitize_strips_control_characters_and_esc() {
        assert_eq!(sanitize("plain title"), "plain title");
        assert_eq!(sanitize("bad\x1b[31mred"), "bad[31mred");
        assert_eq!(sanitize("line1\nline2"), "line1line2");
        assert_eq!(sanitize("col\ttab"), "col tab");
        assert_eq!(sanitize("del\u{7f}x"), "delx");
        assert_eq!(sanitize("\u{1}\u{2}"), "");
        // UTF-8 content survives untouched.
        assert_eq!(sanitize("✔ título — ✖"), "✔ título — ✖");
    }

    #[test]
    fn context_width_is_bounded() {
        let ctx = RenderContext::with_width(Palette::plain(), 200);
        assert_eq!(ctx.width, MAX_WIDTH);
        let ctx = RenderContext::with_width(Palette::plain(), 10);
        assert_eq!(ctx.width, 40);
    }
}
