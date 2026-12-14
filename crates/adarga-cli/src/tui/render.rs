// SPDX-License-Identifier: Apache-2.0
//! Panel rendering: projects the [App](crate::tui::app::App) state onto
//! the frame with ratatui. No logic lives here.

use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{
    Block, BorderType, Borders, Cell, Clear, Gauge, List, ListItem, Paragraph, Row, Table,
};
use ratatui::Frame;

use adarga_core::RuleStatus;

use crate::tui::app::{App, Confirm, InputMode, Screen};
use crate::tui::model::{RuleRow, RunSummary};
use crate::ui::sanitize;

/// Minimum usable panel size; smaller terminals get a message instead of
/// a broken layout (S13).
pub const MIN_WIDTH: u16 = 60;
pub const MIN_HEIGHT: u16 = 20;

/// Visual style of the panel: colour and border shape degrade gracefully
/// with terminal support (S21, S22).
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
}

fn status_style(status: RuleStatus, style: &PanelStyle) -> Style {
    if !style.color {
        return Style::default();
    }
    match status {
        RuleStatus::Pass | RuleStatus::Fixed => Style::default().fg(Color::Green),
        RuleStatus::Failed | RuleStatus::Error => Style::default().fg(Color::Red),
        RuleStatus::Skipped | RuleStatus::Planned => Style::default().fg(Color::Yellow),
    }
}

fn severity_style(severity: &str, style: &PanelStyle) -> Style {
    if !style.color {
        return Style::default();
    }
    match severity {
        "high" => Style::default().fg(Color::Red),
        "medium" => Style::default().fg(Color::Yellow),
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

/// Key hints shown in the footer, per screen and mode.
fn footer(app: &App, unicode: bool) -> String {
    let (updown, sep) = if unicode {
        ("↑/↓", "·")
    } else {
        ("Up/Down", "|")
    };
    if app.input_mode == InputMode::Filtering {
        return format!("type to filter {sep} enter: done {sep} esc: clear");
    }
    match &app.screen {
        Screen::Overview => format!(
            "{updown}: move {sep} a: audit {sep} r: rules {sep} u: runs {sep} ?: help {sep} q: quit"
        ),
        Screen::Rules => format!(
            "{updown}: move {sep} /: filter {sep} tab: category {sep} space: select {sep} enter: details {sep} a: apply {sep} ?: help {sep} q: quit"
        ),
        Screen::Details(_) => format!(
            "{updown}: move {sep} enter/esc: back {sep} ?: help {sep} q: quit"
        ),
        Screen::Runs => format!(
            "{updown}: move {sep} enter: rollback {sep} esc: back {sep} ?: help {sep} q: quit"
        ),
    }
}

/// Header line: adarga name, version and host (S21).
fn header_line(app: &App, style: &PanelStyle) -> Line<'static> {
    let os = app
        .overview
        .host
        .iter()
        .find(|(label, _)| label == "Operating system")
        .map(|(_, value)| value.clone())
        .unwrap_or_else(|| "unknown host".to_string());
    let dot = if style.unicode { "·" } else { "|" };
    Line::from(vec![
        Span::styled("adarga", style.accent()),
        Span::raw(format!(" v{} ", env!("CARGO_PKG_VERSION"))),
        Span::styled(dot, style.dim()),
        Span::raw(format!(" {os} ")),
        Span::styled(dot, style.dim()),
        Span::raw(format!(" profile `{}`", app.profile)),
    ])
}

/// Left navigation entries: label plus the shortcut that jumps there.
const NAV: [(&str, char); 3] = [("Overview", '1'), ("Rules", '2'), ("Runs", '3')];

fn nav_index(screen: &Screen) -> usize {
    match screen {
        Screen::Overview => 0,
        Screen::Rules | Screen::Details(_) => 1,
        Screen::Runs => 2,
    }
}

fn draw_nav(frame: &mut Frame, app: &App, area: Rect, style: &PanelStyle) {
    let current = nav_index(&app.screen);
    let items: Vec<ListItem> = NAV
        .iter()
        .enumerate()
        .map(|(index, (label, key))| {
            let is_current = index == current;
            let marker = if is_current {
                if style.unicode {
                    "›"
                } else {
                    ">"
                }
            } else {
                " "
            };
            ListItem::new(Line::from(vec![
                Span::styled(marker, style.accent()),
                Span::styled(
                    format!(" {label}"),
                    if is_current {
                        Style::default().add_modifier(Modifier::BOLD)
                    } else {
                        Style::default()
                    },
                ),
                Span::styled(format!("  [{key}]"), style.dim()),
            ]))
        })
        .collect();
    let list = List::new(items).block(
        Block::new()
            .borders(Borders::ALL)
            .border_type(style.border_type())
            .title(" adarga "),
    );
    frame.render_widget(list, area);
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
        Constraint::Length(2),
    ])
    .areas(area);

    let header = Paragraph::new(header_line(app, style))
        .style(Style::default().add_modifier(Modifier::BOLD));
    frame.render_widget(header, header_area);

    let [nav_area, content] =
        Layout::horizontal([Constraint::Length(19), Constraint::Min(0)]).areas(body);
    draw_nav(frame, app, nav_area, style);

    match &app.screen {
        Screen::Overview => draw_overview(frame, app, content, style),
        Screen::Rules => draw_rules(frame, app, content, style),
        Screen::Details(rule_id) => draw_details(frame, app, content, rule_id, style),
        Screen::Runs => draw_runs(frame, app, content, style),
    }
    if app.busy() {
        draw_progress_overlay(frame, app, body, style);
    }
    if let Some(confirm) = &app.confirm {
        draw_confirm(frame, body, confirm, style);
    }
    if app.show_help {
        draw_help(frame, body, style);
    }

    // Two full-width footer rows: key hints, then the status message.
    let [hints_area, status_area] =
        Layout::vertical([Constraint::Length(1), Constraint::Length(1)]).areas(footer_area);
    frame.render_widget(
        Paragraph::new(Line::from(Span::styled(
            footer(app, style.unicode),
            style.dim(),
        ))),
        hints_area,
    );
    frame.render_widget(
        Paragraph::new(Line::from(Span::styled(app.status.clone(), style.accent()))),
        status_area,
    );
}

fn draw_overview(frame: &mut Frame, app: &App, area: Rect, style: &PanelStyle) {
    let [top, bottom] = Layout::vertical([Constraint::Min(0), Constraint::Length(10)]).areas(area);
    let [host_area, counts_area] =
        Layout::horizontal([Constraint::Percentage(55), Constraint::Percentage(45)]).areas(top);

    let host_rows: Vec<Row> = app
        .overview
        .host
        .iter()
        .map(|(label, value)| Row::new([label.as_str(), value.as_str()]))
        .collect();
    let host = Table::new(host_rows, [Constraint::Length(18), Constraint::Min(10)])
        .block(
            Block::new()
                .borders(Borders::ALL)
                .border_type(style.border_type())
                .title(" Host "),
        )
        .header(Row::new(["Field", "Value"]));
    frame.render_widget(host, host_area);

    let counts = &app.overview.counts;
    let count_rows = vec![
        Row::new([
            status_span("pass", RuleStatus::Pass, style),
            Span::raw(counts.pass.to_string()),
        ]),
        Row::new([
            status_span("fixed", RuleStatus::Fixed, style),
            Span::raw(counts.fixed.to_string()),
        ]),
        Row::new([
            status_span("fail", RuleStatus::Failed, style),
            Span::raw(counts.failed.to_string()),
        ]),
        Row::new([
            status_span("error", RuleStatus::Error, style),
            Span::raw(counts.error.to_string()),
        ]),
        Row::new([
            status_span("skipped", RuleStatus::Skipped, style),
            Span::raw(counts.skipped.to_string()),
        ]),
        Row::new([
            Span::styled("not audited", style.dim()),
            Span::raw(
                (app.rules.rows.len() as isize
                    - (counts.pass + counts.fixed + counts.failed + counts.skipped + counts.error)
                        as isize)
                    .max(0)
                    .to_string(),
            ),
        ]),
    ];
    let counts_table = Table::new(count_rows, [Constraint::Length(12), Constraint::Length(6)])
        .block(
            Block::new()
                .borders(Borders::ALL)
                .border_type(style.border_type())
                .title(" Rules by result "),
        );
    frame.render_widget(counts_table, counts_area);

    let environment = Paragraph::new(format!(
        "Tools present: {} of {}\nRunning as root: {}\n\n{}",
        app.overview.tool_present,
        app.overview.tool_total,
        if app.overview.is_root { "yes" } else { "no" },
        if app.overview.audited {
            "Last audit: this session (press `a` to re-run)"
        } else {
            "No audit yet — press `a` to check every rule"
        },
    ))
    .block(
        Block::new()
            .borders(Borders::ALL)
            .border_type(style.border_type())
            .title(" Environment "),
    );
    frame.render_widget(environment, bottom);
}

fn status_span(label: &str, status: RuleStatus, style: &PanelStyle) -> Span<'static> {
    let text = format!("{label:<9}");
    if style.color {
        Span::styled(text, status_style(status, style))
    } else {
        Span::raw(text)
    }
}

fn rule_row_line(row: &RuleRow, selected: bool, style: &PanelStyle) -> Line<'static> {
    let mut spans = Vec::new();
    let marker = if selected { "[x] " } else { "[ ] " };
    spans.push(Span::styled(marker, style.accent()));
    let status = match row.status {
        Some(status) => Span::styled(
            format!("{:<5}", status_text(status)),
            status_style(status, style),
        ),
        None => Span::styled("----- ", style.dim()),
    };
    spans.push(status);
    spans.push(Span::styled(
        format!("{:<6}", row.severity),
        severity_style(&row.severity, style),
    ));
    spans.push(Span::raw(format!(
        "{} — {}",
        sanitize(&row.id),
        sanitize(&row.title)
    )));
    Line::from(spans)
}

fn draw_rules(frame: &mut Frame, app: &mut App, area: Rect, style: &PanelStyle) {
    let [list_area, detail_area] =
        Layout::horizontal([Constraint::Percentage(60), Constraint::Percentage(40)]).areas(area);
    let [header_area, list_body] =
        Layout::vertical([Constraint::Length(3), Constraint::Min(0)]).areas(list_area);

    let visible = app.rules.visible();
    let title = if app.rules.filter.text.is_empty() {
        format!(
            " Rules ({}) — {} selected ",
            visible.len(),
            app.rules.selected.len()
        )
    } else {
        format!(
            " Rules ({} match) — {} selected ",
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
        format!("category: {category} (tab to cycle)")
    };
    let header = Paragraph::new(filter_line).block(
        Block::new()
            .borders(Borders::ALL)
            .border_type(style.border_type())
            .title(title),
    );
    frame.render_widget(header, header_area);

    if visible.is_empty() {
        let empty = Paragraph::new(
            "no rules match the filter\n\npress `/` to type a new filter\npress `esc` to clear it",
        )
        .block(
            Block::new()
                .borders(Borders::ALL)
                .border_type(style.border_type()),
        );
        frame.render_widget(empty, list_body);
    } else {
        let items: Vec<ListItem> = visible
            .iter()
            .map(|row| {
                ListItem::new(rule_row_line(
                    row,
                    app.rules.selected.contains(&row.id),
                    style,
                ))
            })
            .collect();
        let mut state = ratatui::widgets::ListState::default();
        state.select(Some(app.rules.cursor));
        let list = List::new(items)
            .block(
                Block::new()
                    .borders(Borders::ALL)
                    .border_type(style.border_type()),
            )
            .highlight_style(Style::default().add_modifier(Modifier::BOLD))
            .highlight_symbol(if style.unicode { "› " } else { "> " });
        frame.render_stateful_widget(list, list_body, &mut state);
    }

    // Right-hand detail pane for the focused rule (S21).
    match app.rules.focused() {
        Some(row) => draw_rule_detail(frame, detail_area, row, style, " Focused rule "),
        None => frame.render_widget(
            Paragraph::new("").block(
                Block::new()
                    .borders(Borders::ALL)
                    .border_type(style.border_type()),
            ),
            detail_area,
        ),
    }
}

fn draw_rule_detail(frame: &mut Frame, area: Rect, row: &RuleRow, style: &PanelStyle, title: &str) {
    let status = match row.status {
        Some(status) => format!("{} ({})", status_text(status), sanitize(&row.message)),
        None => "not audited yet".to_string(),
    };
    let rows = vec![
        Row::new([Span::raw("Rule"), Span::raw(sanitize(&row.id))]),
        Row::new([Span::raw("Title"), Span::raw(sanitize(&row.title))]),
        Row::new([
            Span::raw("Severity"),
            Span::styled(row.severity.clone(), severity_style(&row.severity, style)),
        ]),
        Row::new([Span::raw("Last result"), Span::raw(status)]),
        Row::new([
            Span::raw("Remediation"),
            Span::raw(if row.has_remediation {
                "available".to_string()
            } else {
                "audit-only".to_string()
            }),
        ]),
        Row::new([
            Span::raw("References"),
            Span::raw(if row.refs_line().is_empty() {
                "-".to_string()
            } else {
                row.refs_line()
            }),
        ]),
    ];
    let detail = Table::new(rows, [Constraint::Length(13), Constraint::Min(20)]).block(
        Block::new()
            .borders(Borders::ALL)
            .border_type(style.border_type())
            .title(title),
    );
    frame.render_widget(detail, area);
}

fn draw_details(frame: &mut Frame, app: &App, area: Rect, rule_id: &str, style: &PanelStyle) {
    let Some(row) = app.rules.rows.iter().find(|r| r.id == rule_id) else {
        let missing = Paragraph::new(format!("rule {rule_id} not found (esc to go back)")).block(
            Block::new()
                .borders(Borders::ALL)
                .border_type(style.border_type())
                .title(" Rule "),
        );
        frame.render_widget(missing, area);
        return;
    };
    let [meta_area, description_area] =
        Layout::vertical([Constraint::Min(0), Constraint::Length(10)]).areas(area);
    draw_rule_detail(frame, meta_area, row, style, " Rule details ");
    let description = Paragraph::new(row.description.as_str()).block(
        Block::new()
            .borders(Borders::ALL)
            .border_type(style.border_type())
            .title(" Description "),
    );
    frame.render_widget(description, description_area);
}

fn draw_runs(frame: &mut Frame, app: &mut App, area: Rect, style: &PanelStyle) {
    let [table_area, detail_area] =
        Layout::horizontal([Constraint::Percentage(60), Constraint::Percentage(40)]).areas(area);
    if app.runs.runs.is_empty() {
        let empty = Paragraph::new(
            "no runs recorded yet\n\napply rules (rules screen, `a`)\nto create a run journal",
        )
        .block(
            Block::new()
                .borders(Borders::ALL)
                .border_type(style.border_type())
                .title(" Runs "),
        );
        frame.render_widget(empty, table_area);
        frame.render_widget(
            Paragraph::new("").block(
                Block::new()
                    .borders(Borders::ALL)
                    .border_type(style.border_type()),
            ),
            detail_area,
        );
        return;
    }
    let rows: Vec<Row> = app
        .runs
        .runs
        .iter()
        .map(|run| {
            Row::new([
                Cell::from(sanitize(&run.run_id)),
                Cell::from(if run.dry_run { "dry run" } else { "applied" }),
                Cell::from(if run.rolled_back {
                    "rolled back"
                } else {
                    "active"
                }),
            ])
        })
        .collect();
    let table = Table::new(
        rows,
        [
            Constraint::Length(18),
            Constraint::Length(10),
            Constraint::Length(13),
        ],
    )
    .block(
        Block::new()
            .borders(Borders::ALL)
            .border_type(style.border_type())
            .title(" Runs "),
    )
    .header(Row::new(["RUN", "KIND", "STATE"]))
    .row_highlight_style(Style::default().add_modifier(Modifier::BOLD))
    .highlight_symbol(if style.unicode { "› " } else { "> " });
    let mut state = ratatui::widgets::TableState::default();
    state.select(Some(app.runs.cursor));
    frame.render_stateful_widget(table, table_area, &mut state);

    // Right-hand detail pane for the focused run (S21).
    if let Some(run) = app.runs.focused() {
        draw_run_detail(frame, detail_area, run, style);
    }
}

fn draw_run_detail(frame: &mut Frame, area: Rect, run: &RunSummary, style: &PanelStyle) {
    let counts = &run.counts;
    let rows = vec![
        Row::new([Span::raw("Run"), Span::raw(sanitize(&run.run_id))]),
        Row::new([Span::raw("Started"), Span::raw(sanitize(&run.started_at))]),
        Row::new([Span::raw("Profile"), Span::raw(run.profile.clone())]),
        Row::new([
            Span::raw("Kind"),
            Span::raw(if run.dry_run { "dry run" } else { "applied" }),
        ]),
        Row::new([
            Span::raw("State"),
            Span::raw(if run.rolled_back {
                "rolled back"
            } else {
                "active"
            }),
        ]),
        Row::new([
            Span::raw("Results"),
            Span::raw(if style.unicode {
                format!(
                    "{} pass · {} fixed · {} fail · {} skipped",
                    counts.pass, counts.fixed, counts.failed, counts.skipped
                )
            } else {
                format!(
                    "{} pass | {} fixed | {} fail | {} skipped",
                    counts.pass, counts.fixed, counts.failed, counts.skipped
                )
            }),
        ]),
        Row::new([
            Span::raw("Rules"),
            Span::raw(sanitize(&run.applied_rule_ids.join(", "))),
        ]),
    ];
    let detail = Table::new(rows, [Constraint::Length(9), Constraint::Min(20)]).block(
        Block::new()
            .borders(Borders::ALL)
            .border_type(style.border_type())
            .title(" Focused run "),
    );
    frame.render_widget(detail, area);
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
    let popup = centered(area, 64, 14);
    let rows: Vec<Row> = app
        .progress
        .entries
        .iter()
        .map(|entry| {
            let state = match entry.done {
                Some(status) => Cell::from(status_text(status)).style(status_style(status, style)),
                None => Cell::from(format!("{}…", entry.phase.label())).style(style.accent()),
            };
            Row::new([Cell::from(sanitize(&entry.rule_id)), state])
        })
        .collect();
    let table = Table::new(
        rows,
        [Constraint::Percentage(60), Constraint::Percentage(40)],
    )
    .header(Row::new(["RULE", "PHASE"]));
    let ratio = if app.progress.total == 0 {
        0.0
    } else {
        app.progress.completed() as f64 / app.progress.total as f64
    };
    let gauge = Gauge::default()
        .ratio(ratio.clamp(0.0, 1.0))
        .gauge_style(if style.color {
            Style::default().fg(Color::Cyan)
        } else {
            Style::default()
        });
    frame.render_widget(Clear, popup);
    frame.render_widget(
        Block::new()
            .borders(Borders::ALL)
            .border_type(style.border_type())
            .title(" Engine run (live) "),
        popup,
    );
    let inner = Rect {
        x: popup.x + 1,
        y: popup.y + 1,
        width: popup.width.saturating_sub(2),
        height: popup.height.saturating_sub(2),
    };
    let [inner_table, inner_gauge] =
        Layout::vertical([Constraint::Min(0), Constraint::Length(1)]).areas(inner);
    frame.render_widget(table, inner_table);
    frame.render_widget(gauge, inner_gauge);
}

fn draw_confirm(frame: &mut Frame, area: Rect, confirm: &Confirm, style: &PanelStyle) {
    let (text, title) = match confirm {
        Confirm::Quit => (
            "The engine is running. Quit now?\n\nIf rules are still being applied,\nfinishing is safer; quitting waits\nfor the worker before the panel exits."
                .to_string(),
            " Confirm quit ",
        ),
        Confirm::Apply(ids) => (
            format!(
                "Apply {} rule(s)?\n\n{}\n\nThe engine plans, acts and verifies each rule;\nrollback is available from the Runs screen.",
                ids.len(),
                ids.join(", ")
            ),
            " Confirm apply ",
        ),
        Confirm::Rollback(run_id) => (
            format!(
                "Roll back run {run_id}?\n\nFile backups and service state\nrecorded in the run journal are restored."
            ),
            " Confirm rollback ",
        ),
    };
    let width = 58.min(area.width.saturating_sub(4));
    let popup = centered(area, width, 11);
    frame.render_widget(Clear, popup);
    // Yes/No focus: No is the safe default, visually primary (S21).
    let options = Line::from(vec![
        Span::raw("  "),
        Span::styled("Yes (y)", Style::default().add_modifier(Modifier::BOLD)),
        Span::raw("    "),
        Span::styled("No (n · esc)", style.accent().add_modifier(Modifier::BOLD)),
    ]);
    let paragraph = Paragraph::new(vec![Line::from(text), Line::from(""), options]).block(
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
    let popup = centered(area, 66, 19);
    frame.render_widget(Clear, popup);
    let help = Paragraph::new(
        "adarga panel — keys\n\
         \n\
         1 / 2 / 3       overview · rules · runs\n\
         ↑/↓ or j/k      move\n\
         enter           open details / confirm\n\
         space           select a rule for apply\n\
         /               filter rules by text\n\
         tab             cycle the category filter\n\
         a               audit (overview) / apply selection (rules)\n\
         ?               this help\n\
         q / esc         go back, then quit\n\
         \n\
         The panel runs the real engine: audits are read-only,\n\
         applies plan, act and verify each rule and journal\n\
         the run for `adarga report` and `adarga rollback`.",
    )
    .block(
        Block::new()
            .borders(Borders::ALL)
            .border_type(style.border_type())
            .title(" Help (any key closes) "),
    );
    frame.render_widget(help, popup);
}
