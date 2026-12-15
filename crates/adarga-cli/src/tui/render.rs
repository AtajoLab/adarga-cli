// SPDX-License-Identifier: Apache-2.0
//! Panel rendering: projects the [App](crate::tui::app::App) state onto
//! the frame with ratatui. No logic lives here.
//!
//! Layout follows the DevOps UX specification:
//! - one-line header (adarga bold + breadcrumb left, profile right);
//! - no sidebar, no persistent tabs, no boxes-in-boxes — a 2-cell
//!   horizontal margin and whitespace between groups;
//! - depth navigation Home → Results/Rules/Runs/System → Details → Preview;
//! - a fixed contextual key footer under a thin separator;
//! - cyan for focus and the primary key, `>` + bold for the selection,
//!   red for fail/error, amber for warning/skip, green for pass;
//! - word-wrapped detail text, never truncating tables.

use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, BorderType, Borders, Clear, Gauge, List, ListItem, Paragraph, Wrap};
use ratatui::Frame;

use adarga_core::RuleStatus;

use crate::tui::app::{App, Confirm, InputMode, Screen};
use crate::tui::model::{ResultsFilter, RuleRow};
use crate::ui::sanitize;

/// Minimum usable panel size; smaller terminals get a message instead of
/// a broken layout.
pub const MIN_WIDTH: u16 = 60;
pub const MIN_HEIGHT: u16 = 20;

/// Horizontal margin around the body, per the spec.
const MARGIN: u16 = 2;

/// Visual style of the panel: colour and border shape degrade gracefully
/// with terminal support (NO_COLOR, non-UTF-8 locale).
#[derive(Debug, Clone, Copy)]
pub struct PanelStyle {
    pub color: bool,
    pub unicode: bool,
}

impl PanelStyle {
    pub fn detect() -> Self {
        Self {
            color: crate::ui::Palette::detect().enabled(),
            unicode: crate::ui::Symbols::detect().unicode,
        }
    }

    /// Deterministic full-featured style for tests.
    #[cfg(test)]
    pub fn full() -> Self {
        Self {
            color: true,
            unicode: true,
        }
    }

    fn accent(&self) -> Style {
        if self.color {
            Style::default().fg(Color::Cyan)
        } else {
            Style::default().add_modifier(Modifier::BOLD)
        }
    }

    fn good(&self) -> Style {
        if self.color {
            Style::default().fg(Color::Green)
        } else {
            Style::default().add_modifier(Modifier::BOLD)
        }
    }

    fn bad(&self) -> Style {
        if self.color {
            Style::default().fg(Color::Red)
        } else {
            Style::default().add_modifier(Modifier::BOLD)
        }
    }

    fn warn(&self) -> Style {
        if self.color {
            Style::default().fg(Color::Yellow)
        } else {
            Style::default().add_modifier(Modifier::BOLD)
        }
    }

    fn dim(&self) -> Style {
        if self.color {
            Style::default().fg(Color::DarkGray)
        } else {
            Style::default()
        }
    }

    fn border_type(&self) -> BorderType {
        if self.unicode {
            BorderType::Rounded
        } else {
            BorderType::Plain
        }
    }

    fn ellipsis(&self) -> &'static str {
        if self.unicode {
            "…"
        } else {
            "..."
        }
    }

    fn hline_char(&self) -> &'static str {
        if self.unicode {
            "─"
        } else {
            "-"
        }
    }
}

fn status_style(status: RuleStatus, style: &PanelStyle) -> Style {
    if !style.color {
        return Style::default();
    }
    match status {
        RuleStatus::Pass | RuleStatus::Fixed => style.good(),
        RuleStatus::Failed | RuleStatus::Error => style.bad(),
        RuleStatus::Skipped | RuleStatus::Planned => style.warn(),
    }
}

fn severity_style(severity: &str, style: &PanelStyle) -> Style {
    if !style.color {
        return Style::default();
    }
    match severity {
        "high" => style.bad(),
        "medium" => style.warn(),
        "low" => Style::default().fg(Color::Blue),
        _ => Style::default(),
    }
}

fn status_text(status: RuleStatus) -> &'static str {
    match status {
        RuleStatus::Pass => "PASS",
        RuleStatus::Fixed => "FIXED",
        RuleStatus::Failed => "FAIL",
        RuleStatus::Skipped => "SKIP",
        RuleStatus::Error => "ERROR",
        RuleStatus::Planned => "PLAN",
    }
}

/// Short meaning of a result for the Details screen; the evidence itself
/// lives once in the Finding section, so it is never duplicated above.
fn result_label(status: RuleStatus) -> &'static str {
    match status {
        RuleStatus::Pass => "PASS — compliant",
        RuleStatus::Fixed => "FIXED — remediated",
        RuleStatus::Failed => "FAIL — issue found",
        RuleStatus::Skipped => "SKIP — not checked",
        RuleStatus::Error => "ERROR — check failed",
        RuleStatus::Planned => "PLANNED — change planned",
    }
}

/// Truncate `text` to `width` visible characters with an ellipsis (used
/// only for secondary text; primary content always wraps).
fn truncate(text: &str, width: usize, style: &PanelStyle) -> String {
    let width = width.max(1);
    let mut chars = text.chars();
    let mut out: String = chars.by_ref().take(width).collect();
    if chars.next().is_some() {
        let ellipsis = style.ellipsis();
        if out.chars().count() > ellipsis.chars().count() {
            out.truncate(out.chars().count() - ellipsis.chars().count());
            out.push_str(ellipsis);
        } else {
            out = ellipsis.to_string();
        }
    }
    out
}

/// Wrap `text` at word boundaries into lines of at most `width` chars.
/// A single over-long token stays intact on its own line.
fn wrap_words(text: &str, width: usize) -> Vec<String> {
    let width = width.max(8);
    let mut lines = Vec::new();
    for paragraph in text.split('\n') {
        let mut current = String::new();
        for token in paragraph.split_inclusive(' ') {
            let trimmed = token.trim_end_matches(' ');
            if current.chars().count() + trimmed.chars().count() > width && !current.is_empty() {
                lines.push(current.trim_end().to_string());
                current = String::new();
            }
            if trimmed.chars().count() > width {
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
    if lines.is_empty() {
        lines.push(String::new());
    }
    lines
}

/// Build a list of styled lines from `(text, style)` items, wrapping each
/// to `width`.
fn section_lines(items: &[(String, Style)], width: usize) -> Vec<Line<'static>> {
    let mut lines = Vec::new();
    for (text, style) in items {
        for wrapped in wrap_words(text, width) {
            lines.push(Line::from(Span::styled(wrapped, *style)));
        }
    }
    lines
}

/// A `Rect` inset by `margin` on all four sides.
fn inset(area: Rect, margin: u16) -> Rect {
    Rect {
        x: area.x + margin,
        y: area.y,
        width: area.width.saturating_sub(margin * 2),
        height: area.height,
    }
}

/// The breadcrumb path for the header.
fn breadcrumb(app: &App) -> String {
    match &app.screen {
        Screen::Home => "Home".to_string(),
        Screen::Results => "Home / Audit".to_string(),
        Screen::Rules => "Home / Rules".to_string(),
        Screen::Runs => "Home / Runs".to_string(),
        Screen::System => "Home / System".to_string(),
        Screen::Details(id) => {
            let parent = match app.details_parent.as_ref() {
                Some(Screen::Results) => "Home / Audit",
                _ => "Home / Rules",
            };
            format!("{parent} / {id}")
        }
        Screen::Preview(id) => format!("… / {id} / Preview"),
    }
}

/// One-line header: `adarga` bold + breadcrumb, profile right-aligned.
fn header_line(app: &App, style: &PanelStyle, width: u16) -> Line<'static> {
    let crumb = breadcrumb(app);
    let profile = format!("profile `{}`", app.profile);
    let left_len = "adarga".chars().count() + 2 + crumb.chars().count();
    let pad = width.saturating_sub(left_len as u16 + profile.chars().count() as u16);
    Line::from(vec![
        Span::styled("adarga", style.accent().add_modifier(Modifier::BOLD)),
        Span::raw(format!("  {crumb}")),
        Span::raw(" ".repeat(pad as usize)),
        Span::styled(profile, style.dim()),
    ])
}

/// Footer key hints, per screen; the primary key is highlighted.
fn footer(app: &App, style: &PanelStyle) -> Line<'static> {
    let move_label = if style.unicode { "↑↓" } else { "j/k" };
    if app.input_mode == InputMode::Filtering {
        return Line::from(vec![
            Span::raw("type to filter   "),
            Span::styled("Enter", style.accent()),
            Span::styled(" done   ", style.dim()),
            Span::styled("Esc", style.accent()),
            Span::styled(" clear", style.dim()),
        ]);
    }
    let items: Vec<(&str, &str, bool)> = match &app.screen {
        Screen::Home => vec![
            (move_label, "Move", false),
            ("Enter", "Select", true),
            ("?", "Help", false),
            ("q", "Quit", false),
        ],
        Screen::Results => {
            if app.results.visible(&app.rules.rows).is_empty() {
                if app.results.filter == ResultsFilter::Issues {
                    vec![
                        ("Tab", "Show all", true),
                        ("Esc", "Back", false),
                        ("?", "Help", false),
                    ]
                } else {
                    vec![("Esc", "Back", false), ("?", "Help", false)]
                }
            } else {
                vec![
                    (move_label, "Move", false),
                    ("Enter", "Details", true),
                    ("Tab", "Filter", false),
                    ("Esc", "Back", false),
                    ("?", "Help", false),
                ]
            }
        }
        Screen::Rules => vec![
            (move_label, "Move", false),
            ("/", "Filter", false),
            ("Tab", "Category", false),
            ("Space", "Select", false),
            ("Enter", "Details", true),
            ("a", "Apply", false),
            ("?", "Help", false),
        ],
        Screen::Details(_) => vec![
            (move_label, "Scroll", false),
            ("p", "Preview", true),
            ("a", "Apply", false),
            ("Esc", "Back", false),
            ("?", "Help", false),
        ],
        Screen::Preview(_) => vec![
            (move_label, "Scroll", false),
            ("a", "Apply", true),
            ("Esc", "Back", false),
            ("?", "Help", false),
        ],
        Screen::Runs => vec![
            (move_label, "Move", false),
            ("Enter", "Rollback", true),
            ("Esc", "Back", false),
            ("?", "Help", false),
        ],
        Screen::System => vec![
            (move_label, "Scroll", false),
            ("Esc", "Back", false),
            ("?", "Help", false),
        ],
    };
    let mut spans = Vec::new();
    for (i, (key, action, primary)) in items.iter().enumerate() {
        if i > 0 {
            spans.push(Span::raw("  "));
        }
        spans.push(Span::styled(
            key.to_string(),
            if *primary {
                style.accent().add_modifier(Modifier::BOLD)
            } else {
                style.dim()
            },
        ));
        spans.push(Span::styled(format!(" {action}"), style.dim()));
    }
    Line::from(spans)
}

/// Draw the whole panel. Exposed for the TestBackend smoke test.
pub fn draw(frame: &mut Frame, app: &mut App, style: &PanelStyle) {
    let area = frame.area();
    if area.width < MIN_WIDTH || area.height < MIN_HEIGHT {
        let message = Paragraph::new(format!(
            "terminal too small ({}x{}); adarga needs at least {}x{}",
            area.width, area.height, MIN_WIDTH, MIN_HEIGHT
        ))
        .block(Block::new().borders(Borders::ALL));
        frame.render_widget(message, area);
        return;
    }
    let [header_area, body, footer_area] = Layout::vertical([
        Constraint::Length(1),
        Constraint::Min(0),
        Constraint::Length(3),
    ])
    .areas(area);

    frame.render_widget(
        Paragraph::new(header_line(app, style, area.width)),
        header_area,
    );

    let content = inset(body, MARGIN);
    match &app.screen {
        Screen::Home => draw_home(frame, app, content, style),
        Screen::Results => draw_results(frame, app, content, style),
        Screen::Rules => draw_rules(frame, app, content, style),
        Screen::Details(rule_id) => draw_details(frame, app, content, rule_id, style),
        Screen::Preview(rule_id) => draw_preview(frame, app, content, rule_id, style),
        Screen::Runs => draw_runs(frame, app, content, style),
        Screen::System => draw_system(frame, app, content, style),
    }
    if app.busy() {
        draw_progress_overlay(frame, app, body, style);
    }
    if let Some(confirm) = &app.confirm {
        draw_confirm(frame, body, app, confirm, style);
    }
    if app.show_help {
        draw_help(frame, body, style);
    }

    // Footer: thin separator, then key hints, then the status message.
    let [separator_area, hints_area, status_area] = Layout::vertical([
        Constraint::Length(1),
        Constraint::Length(1),
        Constraint::Length(1),
    ])
    .areas(footer_area);
    let hline = style.hline_char().repeat(area.width as usize);
    frame.render_widget(
        Paragraph::new(Line::from(Span::styled(hline, style.dim()))),
        separator_area,
    );
    frame.render_widget(Paragraph::new(footer(app, style)), hints_area);
    frame.render_widget(
        Paragraph::new(Line::from(Span::styled(app.status.clone(), style.accent()))),
        status_area,
    );
}

/// A focused list: `>` prefix + bold/cyan on the selected item.
fn focused_list<'a>(
    items: Vec<ListItem<'a>>,
    cursor: usize,
    style: &PanelStyle,
) -> (List<'a>, ratatui::widgets::ListState) {
    let mut state = ratatui::widgets::ListState::default();
    state.select(Some(cursor));
    let list = List::new(items)
        .highlight_style(style.accent().add_modifier(Modifier::BOLD))
        .highlight_symbol("> ");
    (list, state)
}

/// Concise system line: operating system + real privileges.
fn system_line(app: &App) -> String {
    let os = app
        .overview
        .host
        .iter()
        .find(|(label, _)| label == "Operating system")
        .map(|(_, value)| value.clone())
        .unwrap_or_else(|| "unknown host".to_string());
    let privilege = if app.overview.is_root {
        "root"
    } else {
        "Unprivileged"
    };
    format!("{os} · {privilege}")
}

fn draw_home(frame: &mut Frame, app: &App, area: Rect, style: &PanelStyle) {
    let width = area.width.max(20) as usize;
    let menu = app.home_menu();
    let lines = vec![
        Line::from(Span::styled(
            "Check this system",
            Style::default().add_modifier(Modifier::BOLD),
        )),
        Line::from(Span::styled(system_line(app), style.dim())),
        Line::from(""),
    ];

    let mut items: Vec<ListItem> = Vec::new();
    for (i, item) in menu.iter().enumerate() {
        let focused = i == app.home_cursor;
        let marker = if focused { ">" } else { " " };
        let label = Span::styled(
            format!("{marker} {:<15}", item.label),
            if focused {
                style.accent().add_modifier(Modifier::BOLD)
            } else {
                Style::default()
            },
        );
        items.push(ListItem::new(Line::from(label)));
        if let Some(subtitle) = &item.subtitle {
            items.push(ListItem::new(Line::from(vec![
                Span::raw("   "),
                Span::styled(
                    truncate(subtitle, width.saturating_sub(4), style),
                    style.dim(),
                ),
            ])));
        }
    }

    let [heading_area, list_area] =
        Layout::vertical([Constraint::Length(3), Constraint::Min(0)]).areas(area);
    frame.render_widget(Paragraph::new(lines), heading_area);
    frame.render_widget(List::new(items), list_area);
}

/// The headline and counts for the Results screen.
fn results_headline(app: &App) -> (String, String) {
    let counts = &app.overview.counts;
    let total = app.rules.rows.len();
    let checked = counts.pass + counts.fixed + counts.failed + counts.error;
    let issues = counts.failed + counts.error;
    let headline = crate::tui::model::audit_headline(counts, total);
    let mut parts = Vec::new();
    if counts.failed > 0 {
        parts.push(format!("{} fail", counts.failed));
    }
    if counts.error > 0 {
        parts.push(format!("{} error", counts.error));
    }
    if counts.pass > 0 {
        parts.push(format!("{} pass", counts.pass));
    }
    if counts.fixed > 0 {
        parts.push(format!("{} fixed", counts.fixed));
    }
    if counts.skipped > 0 {
        parts.push(format!("{} skipped", counts.skipped));
    }
    if counts.planned > 0 {
        parts.push(format!("{} planned", counts.planned));
    }
    // When failures are prioritized, still surface the partial coverage.
    if issues > 0 && checked < total {
        parts.push(format!("{checked} of {total} checked"));
    }
    let breakdown = if parts.is_empty() {
        "no audited rules".to_string()
    } else {
        parts.join(" · ")
    };
    (headline, breakdown)
}

/// One list row for a rule result: status, severity, human title. The
/// title is truncated with an ellipsis to `title_width` (secondary text
/// only; the Detail screen shows the full title).
fn result_line(row: &RuleRow, style: &PanelStyle, title_width: usize) -> Line<'static> {
    let label = row.status.map(status_text).unwrap_or("-----");
    Line::from(vec![
        match row.status {
            Some(status) => Span::styled(format!("{label:<5}"), status_style(status, style)),
            None => Span::styled(format!("{label:<5}"), style.dim()),
        },
        Span::raw("  "),
        Span::styled(
            format!("{:<7}", row.severity),
            severity_style(&row.severity, style),
        ),
        Span::raw(truncate(&sanitize(&row.title), title_width.max(6), style)),
    ])
}

/// Empty Results state: never claim success when nothing was checked. When
/// there were checked rules and no issue, say so; then the recorded skip
/// cause and one useful action. Never prints `rule(s)` or partial commands.
fn empty_results_view(app: &App, style: &PanelStyle) -> Vec<(String, Style)> {
    let counts = &app.overview.counts;
    let total = app.rules.rows.len();
    let checked = counts.pass + counts.fixed + counts.failed + counts.error;
    let mut items: Vec<(String, Style)> = Vec::new();
    if let Some(error) = &app.engine_error {
        items.push((format!("Audit failed: {}", sanitize(error)), style.bad()));
        items.push((String::new(), Style::default()));
        items.push((
            "Run audit again after fixing the cause.".to_string(),
            Style::default(),
        ));
        return items;
    }
    if checked > 0 {
        items.push((
            "No issues found in the rules checked".to_string(),
            Style::default(),
        ));
    } else {
        items.push(("No rules checked".to_string(), style.warn()));
    }
    let mut reasons: Vec<&str> = app
        .rules
        .rows
        .iter()
        .filter(|r| r.status == Some(RuleStatus::Skipped) && !r.message.trim().is_empty())
        .map(|r| r.message.trim())
        .collect();
    reasons.sort_unstable();
    reasons.dedup();
    if counts.skipped > 0 {
        let noun = if counts.skipped == 1 { "rule" } else { "rules" };
        let cause = if reasons.is_empty() {
            "no reason recorded".to_string()
        } else {
            reasons
                .iter()
                .map(|reason| sanitize(reason))
                .collect::<Vec<_>>()
                .join("; ")
        };
        items.push((
            format!("{} {noun} skipped: {cause}", counts.skipped),
            style.warn(),
        ));
    } else if checked == 0 {
        items.push(("No rule produced a result.".to_string(), style.warn()));
    }
    items.push((String::new(), Style::default()));
    if total > 0 {
        items.push((format!("Press Tab to show all {total} rules."), style.dim()));
    } else {
        items.push((
            "Run adarga doctor to inspect the installation.".to_string(),
            style.dim(),
        ));
    }
    items
}

fn draw_results(frame: &mut Frame, app: &mut App, area: Rect, style: &PanelStyle) {
    let (headline, breakdown) = results_headline(app);
    let visible = app.results.visible(&app.rules.rows);

    let mut header_lines: Vec<Line<'static>> = Vec::new();
    header_lines.push(Line::from(Span::styled(
        headline.clone(),
        Style::default().add_modifier(Modifier::BOLD),
    )));
    header_lines.push(Line::from(Span::styled(breakdown, style.dim())));
    let filter_label = match app.results.filter {
        ResultsFilter::Issues => "Issues",
        ResultsFilter::All => "All",
    };
    header_lines.push(Line::from(Span::styled(
        format!("filter: {filter_label} (Tab)"),
        style.dim(),
    )));

    let [header_area, rest] =
        Layout::vertical([Constraint::Length(3), Constraint::Min(0)]).areas(area);
    frame.render_widget(Paragraph::new(header_lines), header_area);

    if visible.is_empty() {
        let items = empty_results_view(app, style);
        let lines = section_lines(&items, rest.width.max(20) as usize);
        frame.render_widget(Paragraph::new(lines).wrap(Wrap { trim: true }), rest);
        return;
    }

    let [list_area, id_area] =
        Layout::vertical([Constraint::Min(0), Constraint::Length(1)]).areas(rest);
    if area.width >= 110 {
        // Detail on the right (40%), with a single vertical separator.
        let list_width = (list_area.width * 60) / 100;
        let [list_col, sep_col, detail_col] = Layout::horizontal([
            Constraint::Length(list_width),
            Constraint::Length(3),
            Constraint::Min(0),
        ])
        .areas(list_area);
        let title_width = list_width.saturating_sub(16) as usize;
        let items: Vec<ListItem> = visible
            .iter()
            .map(|row| ListItem::new(result_line(row, style, title_width)))
            .collect();
        let (list, mut state) = focused_list(items, app.results.cursor, style);
        frame.render_stateful_widget(list, list_col, &mut state);
        let sep = if style.unicode { " │ " } else { " | " };
        let sep_lines: Vec<Line<'static>> = (0..sep_col.height)
            .map(|_| Line::from(Span::styled(sep, style.dim())))
            .collect();
        frame.render_widget(Paragraph::new(sep_lines), sep_col);
        if let Some(row) = app.results.focused(&app.rules.rows) {
            draw_result_detail(frame, detail_col, row, style);
        }
    } else {
        let title_width = list_area.width.saturating_sub(16) as usize;
        let items: Vec<ListItem> = visible
            .iter()
            .map(|row| ListItem::new(result_line(row, style, title_width)))
            .collect();
        let (list, mut state) = focused_list(items, app.results.cursor, style);
        frame.render_stateful_widget(list, list_area, &mut state);
    }

    if let Some(row) = app.results.focused(&app.rules.rows) {
        let position = format!("{}/{}", app.results.cursor + 1, visible.len().max(1));
        frame.render_widget(
            Paragraph::new(Line::from(vec![
                Span::styled(sanitize(&row.id), style.accent()),
                Span::styled(format!("  {position}"), style.dim()),
            ])),
            id_area,
        );
    }
}

/// Compact focused-rule detail for the wide Results layout.
fn draw_result_detail(frame: &mut Frame, area: Rect, row: &RuleRow, style: &PanelStyle) {
    let width = area.width.max(20) as usize;
    let result = match row.status {
        Some(status) => format!("{} — {}", status_text(status), sanitize(&row.message)),
        None => "not checked".to_string(),
    };
    let mut items: Vec<(String, Style)> = Vec::new();
    items.push((
        sanitize(&row.title),
        Style::default().add_modifier(Modifier::BOLD),
    ));
    items.push((sanitize(&row.id), style.accent()));
    items.push((format!("severity {}", row.severity), style.dim()));
    items.push((result, style.dim()));
    if !row.rollback_supported && !row.planned_changes.is_empty() {
        items.push(("Manual rollback required".to_string(), style.warn()));
    }
    if let Some(change) = row.planned_changes.first() {
        items.push((format!("Planned: {change}"), style.accent()));
    }
    let lines = section_lines(&items, width);
    frame.render_widget(Paragraph::new(lines).wrap(Wrap { trim: true }), area);
}

fn draw_rules(frame: &mut Frame, app: &mut App, area: Rect, style: &PanelStyle) {
    let visible = app.rules.visible();
    let title = if app.rules.filter.text.is_empty() {
        format!(
            "Rules ({}) — {} selected",
            visible.len(),
            app.rules.selected.len()
        )
    } else {
        format!(
            "Rules ({} match) — {} selected",
            visible.len(),
            app.rules.selected.len()
        )
    };
    let category = app
        .rules
        .filter
        .category
        .clone()
        .unwrap_or_else(|| "all".to_string());
    let filter_line = if app.input_mode == InputMode::Filtering {
        format!("category: {category} · filter: {}", app.rules.filter.text)
    } else {
        format!("category: {category} (Tab) · / to filter")
    };

    let [header_area, list_area] =
        Layout::vertical([Constraint::Length(2), Constraint::Min(0)]).areas(area);
    frame.render_widget(
        Paragraph::new(vec![
            Line::from(Span::styled(
                title,
                Style::default().add_modifier(Modifier::BOLD),
            )),
            Line::from(Span::styled(filter_line, style.dim())),
        ]),
        header_area,
    );

    if visible.is_empty() {
        frame.render_widget(
            Paragraph::new("no rules match the filter\n\npress `/` to filter · `esc` to clear")
                .block(
                    Block::new()
                        .borders(Borders::ALL)
                        .border_type(style.border_type()),
                ),
            list_area,
        );
        return;
    }
    let items: Vec<ListItem> = visible
        .iter()
        .map(|row| {
            ListItem::new(result_line(
                row,
                style,
                list_area.width.saturating_sub(16) as usize,
            ))
        })
        .collect();
    let (list, mut state) = focused_list(items, app.rules.cursor, style);
    frame.render_stateful_widget(list, list_area, &mut state);
}

/// The sections of the Detail screen, in the spec's order.
fn details_items(row: &RuleRow, style: &PanelStyle) -> Vec<(String, Style)> {
    let mut items: Vec<(String, Style)> = Vec::new();
    items.push((
        sanitize(&row.title),
        Style::default().add_modifier(Modifier::BOLD),
    ));
    let result = match row.status {
        Some(status) => result_label(status).to_string(),
        None => "not checked yet".to_string(),
    };
    items.push((
        sanitize(&row.id),
        Style::default().add_modifier(Modifier::BOLD),
    ));
    items.push((format!("severity {}", row.severity), Style::default()));
    items.push((format!("result {result}"), Style::default()));

    items.push((String::new(), Style::default()));
    items.push((
        "Finding".to_string(),
        Style::default().add_modifier(Modifier::BOLD),
    ));
    let finding = match row.status {
        Some(RuleStatus::Skipped) => {
            let reason = sanitize(row.message.trim());
            if reason.is_empty() {
                "Not evaluated: the audit did not record a reason.".to_string()
            } else {
                format!("Not evaluated: {reason}")
            }
        }
        Some(_) if !row.message.is_empty() => sanitize(&row.message),
        Some(_) => "checked — no diagnostic detail recorded".to_string(),
        None => "not checked yet — run an audit to see the finding".to_string(),
    };
    items.push((finding, Style::default()));

    items.push((String::new(), Style::default()));
    items.push((
        "Planned change".to_string(),
        Style::default().add_modifier(Modifier::BOLD),
    ));
    if row.planned_changes.is_empty() {
        items.push((
            if row.has_remediation {
                "no change listed".to_string()
            } else {
                "audit-only rule — apply makes no change".to_string()
            },
            Style::default(),
        ));
    } else {
        if !row.rollback_supported {
            items.push((
                "Manual rollback required: adarga rollback cannot undo these changes.".to_string(),
                style.warn(),
            ));
        }
        items.push((
            "(static description of the rule's actions)".to_string(),
            style.dim(),
        ));
        for change in &row.planned_changes {
            items.push((format!("• {change}"), Style::default()));
        }
    }

    items.push((String::new(), Style::default()));
    items.push((
        "References".to_string(),
        Style::default().add_modifier(Modifier::BOLD),
    ));
    let refs = if row.refs_line().is_empty() {
        "no standard references".to_string()
    } else {
        row.refs_line()
    };
    items.push((refs, Style::default()));
    items
}

/// Draw the scroll hint in the bottom-right corner when content overflows,
/// so no critical text is cut off silently at 80x24.
fn draw_scroll_indicator(
    frame: &mut Frame,
    area: Rect,
    line_count: usize,
    scroll: usize,
    style: &PanelStyle,
) {
    let visible_height = area.height.saturating_sub(1) as usize;
    let mut indicator = String::new();
    if scroll > 0 {
        indicator.push('↑');
    }
    if scroll + visible_height < line_count {
        indicator.push('↓');
    }
    if !indicator.is_empty() {
        let w = area.width;
        frame.render_widget(
            Paragraph::new(Line::from(Span::styled(indicator, style.dim()))),
            Rect {
                x: area.x + w.saturating_sub(2),
                y: area.y + area.height.saturating_sub(1),
                width: 2,
                height: 1,
            },
        );
    }
}

fn draw_details(frame: &mut Frame, app: &App, area: Rect, rule_id: &str, style: &PanelStyle) {
    let Some(row) = app.rules.rows.iter().find(|r| r.id == rule_id) else {
        frame.render_widget(
            Paragraph::new(format!("rule {rule_id} not found (esc to go back)")),
            area,
        );
        return;
    };
    let width = area.width.max(20) as usize;
    let lines = section_lines(&details_items(row, style), width);
    let line_count = lines.len();
    let body_area = Rect {
        height: area.height.saturating_sub(1),
        ..area
    };
    let visible_height = body_area.height as usize;
    let scroll = app
        .detail_scroll
        .min(lines.len().saturating_sub(visible_height));
    let paragraph = Paragraph::new(lines)
        .wrap(Wrap { trim: true })
        .scroll((scroll as u16, 0));
    frame.render_widget(paragraph, body_area);
    draw_scroll_indicator(frame, area, line_count, scroll, style);
}

fn draw_preview(frame: &mut Frame, app: &App, area: Rect, rule_id: &str, style: &PanelStyle) {
    let Some(row) = app.rules.rows.iter().find(|r| r.id == rule_id) else {
        frame.render_widget(
            Paragraph::new(format!("rule {rule_id} not found (esc to go back)")),
            area,
        );
        return;
    };
    let width = area.width.max(20) as usize;
    let mut items: Vec<(String, Style)> = Vec::new();
    items.push((
        format!("Preview — {}", sanitize(&row.id)),
        Style::default().add_modifier(Modifier::BOLD),
    ));
    items.push((String::new(), Style::default()));

    items.push((
        "Scope".to_string(),
        Style::default().add_modifier(Modifier::BOLD),
    ));
    if row.planned_changes.is_empty() {
        items.push(("audit-only rule — no changes".to_string(), Style::default()));
    } else {
        if !row.rollback_supported {
            items.push((
                "Manual rollback required: adarga rollback cannot undo these changes.".to_string(),
                style.warn(),
            ));
        }
        for change in &row.planned_changes {
            items.push((format!("• {change}"), Style::default()));
        }
    }

    items.push((String::new(), Style::default()));
    items.push((
        "Risks".to_string(),
        Style::default().add_modifier(Modifier::BOLD),
    ));
    items.push((
        format!(
            "requires root: {}",
            if row.requires_root { "yes" } else { "no" }
        ),
        Style::default(),
    ));
    items.push((
        format!(
            "safe in container: {}",
            if row.safe_in_container { "yes" } else { "no" }
        ),
        Style::default(),
    ));
    let rollback = match &row.rollback_note {
        Some(note) if row.rollback_supported => sanitize(note),
        Some(note) => format!("{} (not fully reversible)", sanitize(note)),
        None if row.rollback_supported => "rollback supported".to_string(),
        None => "not reversible by rollback".to_string(),
    };
    items.push((format!("rollback: {rollback}"), Style::default()));

    items.push((String::new(), Style::default()));
    items.push((
        "This preview is a static description of the rule's actions; it is not a simulation."
            .to_string(),
        style.dim(),
    ));

    let lines = section_lines(&items, width);
    let body_area = Rect {
        height: area.height.saturating_sub(1),
        ..area
    };
    let visible_height = body_area.height as usize;
    let scroll = app
        .preview_scroll
        .min(lines.len().saturating_sub(visible_height));
    let line_count = lines.len();
    let paragraph = Paragraph::new(lines)
        .wrap(Wrap { trim: true })
        .scroll((scroll as u16, 0));
    frame.render_widget(paragraph, body_area);
    draw_scroll_indicator(frame, area, line_count, scroll, style);
}

fn draw_runs(frame: &mut Frame, app: &mut App, area: Rect, style: &PanelStyle) {
    let [header_area, rest] =
        Layout::vertical([Constraint::Length(1), Constraint::Min(0)]).areas(area);
    frame.render_widget(
        Paragraph::new(Line::from(Span::styled(
            format!("Run history ({})", app.runs.runs.len()),
            Style::default().add_modifier(Modifier::BOLD),
        ))),
        header_area,
    );

    if app.runs.runs.is_empty() {
        frame.render_widget(
            Paragraph::new("no runs recorded yet\n\napply rules to create a run journal").block(
                Block::new()
                    .borders(Borders::ALL)
                    .border_type(style.border_type()),
            ),
            rest,
        );
        return;
    }

    let [list_area, detail_area] =
        Layout::vertical([Constraint::Min(0), Constraint::Length(1)]).areas(rest);
    let items: Vec<ListItem> = app
        .runs
        .runs
        .iter()
        .map(|run| {
            let line = format!(
                "{:<18}  {:<8}  {:<10}  {}",
                run.run_id,
                if run.dry_run { "dry run" } else { "applied" },
                if run.rolled_back {
                    "rolled back"
                } else {
                    "active"
                },
                run.started_at
            );
            ListItem::new(Line::from(Span::raw(sanitize(&line))))
        })
        .collect();
    let (list, mut state) = focused_list(items, app.runs.cursor, style);
    frame.render_stateful_widget(list, list_area, &mut state);

    if let Some(run) = app.runs.focused() {
        let counts = &run.counts;
        let results = format!(
            "{} pass · {} fixed · {} fail · {} skipped",
            counts.pass, counts.fixed, counts.failed, counts.skipped
        );
        let rules = if run.applied_rule_ids.is_empty() {
            "-".to_string()
        } else {
            run.applied_rule_ids.join(", ")
        };
        frame.render_widget(
            Paragraph::new(Line::from(Span::styled(
                format!(
                    "{results}   ·   rules: {}",
                    truncate(&sanitize(&rules), 40, style)
                ),
                style.dim(),
            ))),
            detail_area,
        );
    }
}

fn draw_system(frame: &mut Frame, app: &App, area: Rect, style: &PanelStyle) {
    let width = area.width.max(20) as usize;
    let mut lines: Vec<Line<'static>> = Vec::new();
    lines.push(Line::from(Span::styled(
        "System details",
        Style::default().add_modifier(Modifier::BOLD),
    )));
    lines.push(Line::from(Span::styled(system_line(app), style.dim())));
    lines.push(Line::from(""));
    for (label, value) in &app.overview.host {
        for wrapped in wrap_words(&format!("{label}: {}", sanitize(value)), width) {
            lines.push(Line::from(Span::raw(wrapped)));
        }
    }
    if app.overview.tool_total > 0 {
        lines.push(Line::from(Span::styled(
            format!(
                "Tools present: {} of {}",
                app.overview.tool_present, app.overview.tool_total
            ),
            style.dim(),
        )));
    }
    if let Some(run) = &app.overview.last_run {
        lines.push(Line::from(Span::styled(
            format!(
                "Last run: {} ({})",
                run.run_id,
                if run.rolled_back {
                    "rolled back"
                } else {
                    "active"
                }
            ),
            style.dim(),
        )));
    }
    let paragraph = Paragraph::new(lines).wrap(Wrap { trim: true });
    frame.render_widget(paragraph, area);
}

/// Centered rectangle inside `area` with the given size.
fn centered(area: Rect, width: u16, height: u16) -> Rect {
    let x = area.x + area.width.saturating_sub(width) / 2;
    let y = area.y + area.height.saturating_sub(height) / 2;
    Rect {
        x,
        y,
        width: width.min(area.width),
        height: height.min(area.height),
    }
}

fn draw_progress_overlay(frame: &mut Frame, app: &App, area: Rect, style: &PanelStyle) {
    let popup = centered(area, 56, 9);
    let current = app
        .progress
        .entries
        .last()
        .map(|e| (sanitize(&e.rule_id), e.phase.label()))
        .unwrap_or_else(|| (String::new(), ""));
    let done = app.progress.completed();
    let total = app.progress.total.max(1);
    let ratio = (done as f64 / total as f64).clamp(0.0, 1.0);
    let gauge = Gauge::default().ratio(ratio).gauge_style(if style.color {
        Style::default().fg(Color::Cyan)
    } else {
        Style::default()
    });
    frame.render_widget(Clear, popup);
    let inner = Rect {
        x: popup.x + 2,
        y: popup.y + 1,
        width: popup.width.saturating_sub(4),
        height: popup.height.saturating_sub(2),
    };
    frame.render_widget(
        Block::new()
            .borders(Borders::ALL)
            .border_type(style.border_type())
            .title(" Engine run (live) "),
        popup,
    );
    let [text_area, gauge_area] =
        Layout::vertical([Constraint::Min(0), Constraint::Length(1)]).areas(inner);
    frame.render_widget(
        Paragraph::new(vec![
            Line::from(Span::styled(
                format!("{done}/{total}"),
                Style::default().add_modifier(Modifier::BOLD),
            )),
            Line::from(vec![
                Span::styled(current.0, style.accent()),
                Span::styled(format!("  ({})", current.1), style.dim()),
            ]),
        ]),
        text_area,
    );
    frame.render_widget(gauge, gauge_area);
}

/// Text and title of a pending confirmation dialog. Shared by the overlay
/// and the scope tests so the confirmation names exactly the rules the
/// preview or selection showed.
pub(crate) fn confirm_view(app: &App, confirm: &Confirm) -> (String, &'static str) {
    match confirm {
        Confirm::Quit => (
            "The engine is running. Quit now?\n\nIf rules are still being applied,\nfinishing is safer; quitting waits\nfor the worker before the panel exits."
                .to_string(),
            " Confirm quit ",
        ),
        Confirm::Apply(ids) => {
            let word = if ids.len() == 1 { "rule" } else { "rules" };
            // Cap the listing so the popup always keeps its title, warning
            // and cancel control visible on an 80x24 terminal.
            const MAX_LISTED: usize = 5;
            let mut listing: Vec<String> = ids
                .iter()
                .take(MAX_LISTED)
                .map(|id| match app.rules.rows.iter().find(|r| &r.id == id) {
                    Some(row) => format!("{} — {}", sanitize(&row.id), sanitize(&row.title)),
                    None => sanitize(id),
                })
                .collect();
            if ids.len() > MAX_LISTED {
                listing.push(format!("… and {} more", ids.len() - MAX_LISTED));
            }
            let listing = listing.join("\n");
            // Rollback warning comes from the rule metadata of the real
            // scope; there is no generic rollback promise.
            let mut manual: Vec<String> = Vec::new();
            let mut unknown: Vec<String> = Vec::new();
            let mut reversible: Vec<String> = Vec::new();
            for id in ids {
                match app.rules.rows.iter().find(|r| &r.id == id) {
                    Some(row) if row.rollback_supported => reversible.push(sanitize(id)),
                    Some(_) => manual.push(sanitize(id)),
                    None => unknown.push(sanitize(id)),
                }
            }
            let mut lines = vec![
                format!("Apply {n} {word}?", n = ids.len()),
                String::new(),
                listing,
                String::new(),
            ];
            if !manual.is_empty() {
                lines.push(format!(
                    "Manual rollback required: {} — adarga rollback cannot undo these changes.",
                    manual.join(", ")
                ));
            }
            if !unknown.is_empty() {
                lines.push(format!(
                    "Rollback not confirmed for {}: no rule metadata available; review the details before applying.",
                    unknown.join(", ")
                ));
            }
            if !reversible.is_empty() && (!manual.is_empty() || !unknown.is_empty()) {
                lines.push(format!(
                    "Rollback supported: {}.",
                    reversible.join(", ")
                ));
            }
            lines.push("The engine plans, acts and verifies each rule.".to_string());
            (lines.join("\n"), " Confirm apply ")
        }
        Confirm::Rollback(run_id) => (
            format!(
                "Roll back run {run_id}?\n\nFile backups and service state\nrecorded in the run journal are restored."
            ),
            " Confirm rollback ",
        ),
    }
}

fn draw_confirm(frame: &mut Frame, area: Rect, app: &App, confirm: &Confirm, style: &PanelStyle) {
    let (text, title) = confirm_view(app, confirm);
    let width = 58.min(area.width.saturating_sub(4));
    let inner_width = width.saturating_sub(2).max(8) as usize;
    // Wrap the text ourselves so the popup can be sized to its content and
    // always reserve the last inner line for the cancel control, keeping
    // title, ID/title, warning and cancel visible at 80x24 and 120x36.
    let mut content: Vec<String> = Vec::new();
    for line in text.lines() {
        content.extend(wrap_words(line, inner_width));
    }
    let height = (content.len() as u16 + 4).clamp(5, area.height);
    let popup = centered(area, width, height);
    frame.render_widget(Clear, popup);
    let max_text_lines = (height.saturating_sub(4)) as usize;
    if content.len() > max_text_lines {
        content.truncate(max_text_lines);
        if let Some(last) = content.last_mut() {
            *last = "…".to_string();
        }
    }
    let options = Line::from(vec![
        Span::raw("  "),
        Span::styled("Yes (y)", Style::default().add_modifier(Modifier::BOLD)),
        Span::raw("    "),
        Span::styled("No (n · esc)", style.accent().add_modifier(Modifier::BOLD)),
    ]);
    let mut lines: Vec<Line<'static>> = content.into_iter().map(Line::from).collect();
    lines.push(Line::from(""));
    lines.push(options);
    let paragraph = Paragraph::new(lines).block(
        Block::new()
            .borders(Borders::ALL)
            .border_type(style.border_type())
            .title(title)
            .border_style(if style.color {
                Style::default().fg(Color::Yellow)
            } else {
                Style::default()
            }),
    );
    frame.render_widget(paragraph, popup);
}

fn draw_help(frame: &mut Frame, area: Rect, style: &PanelStyle) {
    frame.render_widget(Clear, area);
    let width = 56.min(area.width.saturating_sub(2));
    let height = 16.min(area.height.saturating_sub(2));
    let popup = centered(area, width, height);
    let help = Paragraph::new(
        "adarga panel — keys\n\
         \n\
         ↑/↓ or j/k      move\n\
         Enter           select / open details / confirm\n\
         Space           select a rule for apply\n\
         /               filter rules by text\n\
         Tab             cycle filter (category / issues)\n\
         a               apply the selection (confirmed)\n\
         p               preview a rule (details)\n\
         Esc             back one level\n\
         q               quit (home)\n\
         ?               this help\n\
         \n\
         Audits are read-only. Apply plans, acts and\n\
         verifies each rule and journals the run.",
    )
    .wrap(Wrap { trim: true })
    .block(
        Block::new()
            .borders(Borders::ALL)
            .border_type(style.border_type())
            .title(" Help (any key closes) "),
    );
    frame.render_widget(help, popup);
}
