// SPDX-License-Identifier: Apache-2.0
//! The full-screen panel (`adarga` with no arguments, or `adarga tui`).
//!
//! Runs the real engine on a worker thread that reports through an mpsc
//! channel (S12); the UI thread only polls crossterm events, drains the
//! channel and draws.

mod app;
pub(crate) mod model;
mod render;

use app::{App, EngineMsg, EngineTask};

use std::sync::mpsc;
use std::time::Duration;

use anyhow::{anyhow, Result};

/// The single key type the app logic needs (keeps `app.rs` free of
/// crossterm).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Key {
    Char(char),
    Up,
    Down,
    Enter,
    Esc,
    Backspace,
    Tab,
    /// Ctrl-C: quit (with confirmation while the engine is busy).
    CtrlC,
}

/// Everything the engine thread needs to run a task. Cheap to clone:
/// the rule set is shared, not copied per task.
#[derive(Clone)]
pub struct EngineContext {
    pub rules: std::sync::Arc<Vec<adarga_core::Rule>>,
    pub profile: std::sync::Arc<adarga_core::ResolvedProfile>,
    pub config: std::sync::Arc<toml::Table>,
    pub state_root: String,
}

impl EngineContext {
    pub fn new(
        rules: Vec<adarga_core::Rule>,
        profile: adarga_core::ResolvedProfile,
        config: toml::Table,
        state_root: String,
    ) -> Self {
        Self {
            rules: std::sync::Arc::new(rules),
            profile: std::sync::Arc::new(profile),
            config: std::sync::Arc::new(config),
            state_root,
        }
    }
}

/// Run `task` on a worker thread, reporting through `tx`. The thread
/// constructs its own `RealSystem`; engine calls are blocking.
pub fn spawn_engine_task(
    task: EngineTask,
    ctx: EngineContext,
    tx: mpsc::Sender<EngineMsg>,
) -> std::thread::JoinHandle<()> {
    std::thread::spawn(move || {
        let system = adarga_core::RealSystem::new();
        let report = |tx: &mpsc::Sender<EngineMsg>, msg: EngineMsg| {
            if tx.send(msg).is_err() {
                // The UI went away; finish quietly.
            }
        };
        let progress = |event: adarga_core::ProgressEvent| {
            let _ = tx.send(EngineMsg::Progress(event));
        };
        let result = match task {
            EngineTask::Audit => adarga_core::audit_with_progress(
                &system,
                &ctx.rules,
                &ctx.profile,
                &ctx.config,
                None,
                Some(&progress),
            )
            .map(EngineMsg::AuditDone)
            .map_err(anyhow::Error::from),
            EngineTask::Apply(ids) => {
                let options = adarga_core::ApplyOptions {
                    profile_name: ctx.profile.name.clone(),
                    dry_run: false,
                    only: Some(ids),
                    state_root: ctx.state_root.clone(),
                    // The panel has no guided pre-flight prompt; the engine
                    // fails ssh.hardening closed here and points the operator
                    // to `adarga apply`, which runs the guided flow.
                    ssh_access: None,
                };
                adarga_core::apply_with_progress(
                    &system,
                    &ctx.rules,
                    &ctx.profile,
                    &ctx.config,
                    &options,
                    Some(&progress),
                )
                .map(EngineMsg::ApplyDone)
                .map_err(anyhow::Error::from)
            }
            EngineTask::Rollback(run_id) => {
                let dir = adarga_core::run_dir(&ctx.state_root, &run_id);
                adarga_core::load_manifest(&system, &dir)
                    .map_err(|e| anyhow!("loading run manifest: {e}"))
                    .and_then(|record| {
                        adarga_core::rollback(&system, &record)
                            .map(EngineMsg::RollbackDone)
                            .map_err(|e| anyhow!("rollback failed: {e}"))
                    })
            }
        };
        match result {
            Ok(msg) => report(&tx, msg),
            Err(error) => report(&tx, EngineMsg::Failed(error.to_string())),
        }
    })
}

/// Map a crossterm key event to the app key type.
fn map_key(event: crossterm::event::Event) -> Option<Key> {
    use crossterm::event::{Event, KeyCode, KeyEventKind};
    match event {
        Event::Key(key) if key.kind == KeyEventKind::Press => {
            if key.code == KeyCode::Char('c')
                && key
                    .modifiers
                    .contains(crossterm::event::KeyModifiers::CONTROL)
            {
                return Some(Key::CtrlC);
            }
            match key.code {
                KeyCode::Char(ch) => Some(Key::Char(ch)),
                KeyCode::Up => Some(Key::Up),
                KeyCode::Down => Some(Key::Down),
                KeyCode::Enter => Some(Key::Enter),
                KeyCode::Esc => Some(Key::Esc),
                KeyCode::Backspace => Some(Key::Backspace),
                KeyCode::Tab => Some(Key::Tab),
                _ => None,
            }
        }
        _ => None,
    }
}

/// Collect the initial panel data: doctor report, the profile's rule rows
/// and the recorded runs.
fn collect_initial_state(
    ctx: &EngineContext,
) -> Result<(model::OverviewModel, model::RulesModel, model::RunsModel)> {
    let system = adarga_core::RealSystem::new();
    let doctor_items = crate::doctor::collect(&system);
    let mut overview = model::OverviewModel::from_doctor(&doctor_items);
    let rows = ctx
        .rules
        .iter()
        .map(|rule| {
            let params = adarga_core::resolve_params(
                &rule.params,
                ctx.profile.rule_params.get(&rule.id),
                &ctx.config,
            );
            model::RuleRow::from_rule(rule, None, String::new(), &params)
        })
        .collect();
    let rules = model::RulesModel::new(rows);
    let mut runs = model::RunsModel::default();
    for run in adarga_core::list_runs(&system, &ctx.state_root)
        .into_iter()
        .rev()
    {
        let dir = adarga_core::run_dir(&ctx.state_root, &run);
        if let Ok(record) = adarga_core::load_manifest(&system, &dir) {
            runs.runs.push(model::RunSummary::from_record(&record));
        }
    }
    if let Some(first) = runs.runs.first() {
        overview.last_run = Some(first.clone());
    }
    Ok((overview, rules, runs))
}

/// Entry point: set the terminal up, run the panel loop, always restore.
/// `ratatui::run` installs a panic hook that restores the terminal
/// before panicking, and Ctrl-C is mapped to quit below.
///
/// Restoration failures are contained (finding 2): if ratatui's restore
/// cannot fully recover (for example raw-mode disable fails), the panel
/// still explicitly leaves the alternate screen and disables raw mode
/// itself, so the shell prompt is never left inside the panel buffer.
pub fn run(ctx: EngineContext, profile_name: String) -> Result<()> {
    let (overview, rules, runs) = collect_initial_state(&ctx)?;
    let mut app = App::new(overview, rules, runs, profile_name);
    let result = run_panel(&mut app, &ctx);
    restore_terminal_best_effort();
    result
}

/// Best-effort terminal restore: try ratatui's restore, and if any part
/// of it failed, fall back to the raw crossterm sequence so the
/// alternate screen is left regardless (finding 2).
fn restore_terminal_best_effort() {
    ratatui::restore();
    // Idempotent belt-and-braces pass: leave the alternate screen and
    // disable raw mode even when the restore above reported an error.
    let _ = crossterm::terminal::disable_raw_mode();
    let _ = crossterm::execute!(std::io::stdout(), crossterm::terminal::LeaveAlternateScreen);
}

fn run_panel(app: &mut App, ctx: &EngineContext) -> Result<()> {
    let (tx, rx) = mpsc::channel::<EngineMsg>();
    let panel_style = render::PanelStyle::detect();
    let mut worker: Option<std::thread::JoinHandle<()>> = None;
    ratatui::run(|terminal| -> Result<()> {
        loop {
            terminal.draw(|frame| render::draw(frame, app, &panel_style))?;
            // Poll input with a short timeout so engine messages drain
            // promptly even without key presses.
            if crossterm::event::poll(Duration::from_millis(100))? {
                if let Some(key) = map_key(crossterm::event::read()?) {
                    app.on_key(key);
                }
            }
            // Launch a queued task (set by the confirmation flow). The
            // join handle is kept so quit can wait for the worker
            // instead of letting process exit kill an apply mid-flight
            // (finding 7).
            if app.task.is_some() && worker.is_none() {
                if let Some(task) = app.task.clone() {
                    worker = Some(spawn_engine_task(task, ctx.clone(), tx.clone()));
                }
            }
            // Drain engine messages.
            while let Ok(msg) = rx.try_recv() {
                let refresh_runs = matches!(msg, EngineMsg::ApplyDone(_))
                    || matches!(msg, EngineMsg::RollbackDone(_));
                app.on_engine_msg(msg);
                if refresh_runs {
                    refresh_runs_after_run(app, ctx);
                }
            }
            // Reap a finished worker: a panic is surfaced and the panel
            // returns to idle instead of being busy forever.
            if let Some(handle) = worker.take() {
                if handle.is_finished() {
                    match handle.join() {
                        Ok(()) => {}
                        Err(_) => {
                            app.on_worker_panic();
                        }
                    }
                    worker = None;
                } else {
                    worker = Some(handle);
                }
            }
            if app.should_quit {
                // The app refuses to set this while busy; if it is set
                // anyway (idle path), wait for a still-joining worker so
                // a racing apply finishes and registers its manifest.
                if let Some(handle) = worker.take() {
                    let _ = handle.join();
                }
                return Ok(());
            }
        }
    })?;
    Ok(())
}

fn refresh_runs_after_run(app: &mut App, ctx: &EngineContext) {
    let system = adarga_core::RealSystem::new();
    let mut runs = model::RunsModel::default();
    for run in adarga_core::list_runs(&system, &ctx.state_root)
        .into_iter()
        .rev()
    {
        let dir = adarga_core::run_dir(&ctx.state_root, &run);
        if let Ok(record) = adarga_core::load_manifest(&system, &dir) {
            runs.runs.push(model::RunSummary::from_record(&record));
        }
    }
    app.runs = runs;
}

#[cfg(test)]
mod tests {
    use super::app::{Confirm, Screen};
    use super::*;
    use ratatui::backend::TestBackend;

    fn fixture_app() -> App {
        let rows = vec![
            model::RuleRow {
                id: "ssh.hardening".to_string(),
                title: "OpenSSH server hardening drop-in".to_string(),
                category: "ssh".to_string(),
                severity: "high".to_string(),
                ens: "op.acc.6".to_string(),
                cis: "sshd_disable_root_login".to_string(),
                ccn_stic: String::new(),
                description: "Restricts the SSH server configuration.".to_string(),
                has_remediation: true,
                status: Some(adarga_core::RuleStatus::Failed),
                message: "sshd_config.d drop-in missing".to_string(),
                planned_changes: vec![
                    "write /etc/ssh/sshd_config.d/00-hardening.conf (mode 0600)".to_string()
                ],
                rollback_note: None,
                requires_root: true,
                safe_in_container: false,
                rollback_supported: true,
                platform: None,
            },
            model::RuleRow {
                id: "banner.legal".to_string(),
                title: "Legal warning banner".to_string(),
                category: "banner".to_string(),
                severity: "low".to_string(),
                ens: "op.acc.2".to_string(),
                cis: String::new(),
                ccn_stic: String::new(),
                description: "Installs the legal banner.".to_string(),
                has_remediation: true,
                status: Some(adarga_core::RuleStatus::Skipped),
                message: "requires root".to_string(),
                planned_changes: Vec::new(),
                rollback_note: None,
                requires_root: true,
                safe_in_container: true,
                rollback_supported: true,
                platform: None,
            },
        ];
        let last_run = model::RunSummary {
            run_id: "20260101T0000".to_string(),
            started_at: "2026-01-01T00:00:00Z".to_string(),
            profile: "base".to_string(),
            dry_run: false,
            rolled_back: false,
            counts: Default::default(),
            applied_rule_ids: vec!["ssh.hardening".to_string()],
        };
        let overview = model::OverviewModel {
            host: vec![
                (
                    "Operating system".to_string(),
                    "Ubuntu 24.04 LTS".to_string(),
                ),
                ("Running as root".to_string(), "no".to_string()),
            ],
            tool_present: 7,
            tool_total: 10,
            is_root: false,
            counts: adarga_core::StatusCounts {
                pass: 0,
                fixed: 0,
                failed: 1,
                skipped: 1,
                error: 0,
                planned: 0,
            },
            audited: true,
            last_run: Some(last_run.clone()),
        };
        let rules = {
            let mut rules = model::RulesModel::new(rows);
            rules.cursor = 0;
            rules
        };
        let runs = model::RunsModel {
            runs: vec![last_run],
            cursor: 0,
        };
        App::new(overview, rules, runs, "base".to_string())
    }

    fn firewall_row(status: adarga_core::RuleStatus) -> model::RuleRow {
        let rule: adarga_core::Rule = toml::from_str(include_str!("../../rules/firewall.ufw.toml"))
            .expect("parse firewall rule");
        let config: toml::Table =
            toml::from_str("[firewall]\nallowed_ports = [22, 80, 443]\ntrusted_interface = \"\"\n")
                .expect("parse firewall config");
        let params = adarga_core::resolve_params(&rule.params, None, &config);
        model::RuleRow::from_rule(
            &rule,
            Some(status),
            "requires root; re-run as root".to_string(),
            &params,
        )
    }

    /// Helper: render `app` once on a TestBackend and return the drawn
    /// text, one line per buffer row.
    fn render_to_text(app: &mut App, width: u16, height: u16) -> String {
        let mut terminal = ratatui::Terminal::new(TestBackend::new(width, height)).unwrap();
        let frame = terminal
            .draw(|f| render::draw(f, app, &render::PanelStyle::full()))
            .unwrap();
        let mut lines = Vec::new();
        for row in 0..height {
            let mut line = String::new();
            for col in 0..width {
                let cell = frame.buffer.cell((col, row));
                line.push_str(cell.map_or("", |c| c.symbol()));
            }
            lines.push(line.trim_end().to_string());
        }
        lines.join("\n")
    }

    /// Smoke test (S15): every screen's view-model renders without
    /// panicking on the TestBackend.
    #[test]
    fn every_screen_renders_without_panicking() {
        let screens = [
            Screen::Home,
            Screen::Results,
            Screen::Rules,
            Screen::Details("ssh.hardening".to_string()),
            Screen::Preview("ssh.hardening".to_string()),
            Screen::Runs,
            Screen::System,
        ];
        for screen in screens {
            let mut app = fixture_app();
            app.screen = screen.clone();
            let text = render_to_text(&mut app, 80, 24);
            assert!(!text.trim().is_empty(), "{screen:?} drew nothing");
        }
    }

    #[test]
    fn help_confirm_and_progress_overlays_render() {
        let mut app = fixture_app();
        app.show_help = true;
        let text = render_to_text(&mut app, 80, 24);
        assert!(text.contains("keys"), "help overlay missing: {text}");

        app.show_help = false;
        app.confirm = Some(Confirm::Apply(vec!["ssh.hardening".to_string()]));
        let text = render_to_text(&mut app, 80, 24);
        assert!(text.contains("Confirm apply"), "{text}");

        app.confirm = None;
        app.request(super::app::EngineTask::Audit);
        app.on_engine_msg(EngineMsg::Progress(
            adarga_core::ProgressEvent::PhaseStart {
                rule_id: "ssh.hardening".to_string(),
                index: 0,
                total: 2,
                phase: adarga_core::Phase::Audit,
            },
        ));
        let text = render_to_text(&mut app, 80, 24);
        assert!(text.contains("Engine run"), "{text}");
    }

    #[test]
    fn preview_and_confirmation_name_the_same_rule_scope() {
        let mut app = fixture_app();
        app.screen = Screen::Preview("ssh.hardening".to_string());
        let preview = render_to_text(&mut app, 120, 36);
        assert!(preview.contains("Preview — ssh.hardening"), "{preview}");
        assert!(
            preview.contains("write /etc/ssh/sshd_config.d/00-hardening.conf"),
            "{preview}"
        );

        let confirm = Confirm::Apply(vec!["ssh.hardening".to_string()]);
        let (text, title) = super::render::confirm_view(&app, &confirm);
        assert!(title.contains("Confirm apply"), "{title}");
        assert!(text.contains("Apply 1 rule?"), "{text}");
        assert!(
            text.contains("ssh.hardening — OpenSSH server hardening drop-in"),
            "{text}"
        );
        // No other rule leaks into the confirmation scope.
        assert!(!text.contains("banner.legal"), "{text}");
    }

    /// Results at 120x36 separates list and detail with a single vertical
    /// rule and never concatenates the list title with the detail title.
    #[test]
    fn wide_results_split_list_and_detail_without_concatenation() {
        let mut app = fixture_app();
        app.screen = Screen::Results;
        let text = render_to_text(&mut app, 120, 36);
        let row = text
            .lines()
            .find(|l| l.contains("FAIL") && l.contains("OpenSSH"))
            .unwrap_or_else(|| panic!("results row missing: {text}"));
        assert!(row.contains(" │ "), "row must split list and detail: {row}");
        assert!(
            !row.contains("OpenSSH server hardening drop-inOpenSSH")
                && !row.contains("OpenSSH server hardening drop-in  OpenSSH"),
            "titles must stay in their own columns: {row}"
        );
    }

    /// Empty Issues filter in a partial audit that checked at least one
    /// rule: no issues in checked rules, the real skip cause and a single
    /// action, with no inactive move/detail keys and no `rule(s)`.
    #[test]
    fn empty_issues_filter_with_checked_rules_explains_cause_and_action() {
        let mut app = fixture_app();
        app.rules.rows[0].status = Some(adarga_core::RuleStatus::Pass);
        app.rules.rows[0].message = String::new();
        app.rules.rows[1].status = Some(adarga_core::RuleStatus::Skipped);
        app.rules.rows[1].message = "requires root; re-run as root".to_string();
        app.overview.counts = adarga_core::StatusCounts {
            pass: 1,
            fixed: 0,
            failed: 0,
            skipped: 1,
            error: 0,
            planned: 0,
        };
        app.results.filter = super::model::ResultsFilter::Issues;
        app.screen = Screen::Results;
        let text = render_to_text(&mut app, 80, 24);
        assert!(text.contains("Partial audit · 1 of 2 checked"), "{text}");
        assert!(
            text.contains("No issues found in the rules checked"),
            "{text}"
        );
        assert!(
            text.contains("1 rule skipped: requires root; re-run as root"),
            "{text}"
        );
        assert!(text.contains("Press Tab to show all 2 rules."), "{text}");
        assert!(text.contains("Tab Show all"), "footer: {text}");
        assert!(text.contains("Esc Back"), "{text}");
        assert!(text.contains("? Help"), "{text}");
        assert!(!text.contains("rule(s)"), "{text}");
        assert!(!text.contains("Move"), "{text}");
        assert!(!text.contains("Enter Details"), "{text}");
        assert!(!text.contains("audit complete"), "{text}");
        assert!(!text.contains("rootRe-run"), "{text}");
    }

    /// Empty Issues filter with zero checked rules says `No rules checked`,
    /// never `No issues found in the rules checked`.
    #[test]
    fn empty_issues_filter_without_checked_rules_says_no_rules_checked() {
        let mut app = fixture_app();
        for row in &mut app.rules.rows {
            row.status = Some(adarga_core::RuleStatus::Skipped);
            row.message = "requires root; re-run as root".to_string();
        }
        app.overview.counts = adarga_core::StatusCounts {
            pass: 0,
            fixed: 0,
            failed: 0,
            skipped: 2,
            error: 0,
            planned: 0,
        };
        app.results.filter = super::model::ResultsFilter::Issues;
        app.screen = Screen::Results;
        let text = render_to_text(&mut app, 80, 24);
        assert!(text.contains("No rules checked"), "{text}");
        assert!(
            !text.contains("No issues found in the rules checked"),
            "{text}"
        );
        assert!(text.contains("2 rules skipped"), "{text}");
        assert!(text.contains("Tab Show all"), "{text}");
        assert!(!text.contains("rule(s)"), "{text}");
    }

    /// The vertical separator at 120 columns is continuous for the whole
    /// height of the list column, including rows after the first.
    #[test]
    fn wide_results_separator_is_continuous_across_list_rows() {
        let mut app = fixture_app();
        app.screen = Screen::Results;
        let text = render_to_text(&mut app, 120, 36);
        let lines: Vec<&str> = text.lines().collect();
        let first = lines
            .iter()
            .position(|line| line.contains("FAIL") && line.contains("OpenSSH"))
            .unwrap_or_else(|| panic!("first result row missing: {text}"));
        let footer = lines
            .iter()
            .position(|line| line.contains("1/2") && line.contains("ssh.hardening"))
            .unwrap_or_else(|| panic!("id footer missing: {text}"));
        let sep_col = lines[first]
            .chars()
            .position(|ch| ch == '│')
            .unwrap_or_else(|| panic!("separator missing on first row: {}", lines[first]));
        assert!(
            footer > first + 1,
            "expected list rows before footer: {text}"
        );
        for (index, line) in lines.iter().enumerate().take(footer).skip(first) {
            assert_eq!(
                line.chars().nth(sep_col),
                Some('│'),
                "separator missing on row {index}: {line:?}\n{text}"
            );
        }
    }

    /// UFW detail and preview show human descriptions with real values
    /// and the pending condition, manual rollback before changes, no
    /// duplicated SKIP reason, and a scroll indicator at 80x24.
    #[test]
    fn firewall_detail_and_preview_are_human_and_never_print_templates() {
        let mut app = fixture_app();
        app.rules
            .rows
            .push(firewall_row(adarga_core::RuleStatus::Skipped));

        app.screen = Screen::Details("firewall.ufw".to_string());
        let detail = render_to_text(&mut app, 120, 36);
        assert!(!detail.contains("{{"), "{detail}");
        assert!(!detail.contains("allow in on"), "{detail}");
        assert!(detail.contains("port 22"), "{detail}");
        assert!(detail.contains("port 80"), "{detail}");
        assert!(detail.contains("port 443"), "{detail}");
        assert!(
            detail.contains("skipped until firewall.trusted_interface is set"),
            "{detail}"
        );
        assert!(detail.contains("Manual rollback required"), "{detail}");
        assert!(detail.contains("static description"), "{detail}");
        assert_eq!(
            detail.matches("requires root").count(),
            1,
            "SKIP reason must not be duplicated in result and Finding: {detail}"
        );
        assert!(!detail.contains("audit complete"), "{detail}");

        app.screen = Screen::Preview("firewall.ufw".to_string());
        let preview = render_to_text(&mut app, 120, 36);
        assert!(!preview.contains("{{"), "{preview}");
        assert!(!preview.contains("allow in on"), "{preview}");
        assert!(preview.contains("Manual rollback required"), "{preview}");
        assert!(preview.contains("static description"), "{preview}");
        assert!(
            preview.contains("skipped until firewall.trusted_interface is set"),
            "{preview}"
        );

        // At 80x24 the content overflows: a scroll indicator must be shown
        // instead of silently cutting critical lines.
        let detail_small = render_to_text(&mut app, 80, 24);
        assert!(
            detail_small.contains('↓'),
            "detail scroll hint: {detail_small}"
        );
        let preview_small = render_to_text(&mut app, 80, 24);
        assert!(
            preview_small.contains('↓'),
            "preview scroll hint: {preview_small}"
        );
        assert!(!preview_small.contains("{{"), "{preview_small}");
        assert!(!preview_small.contains("allow in on"), "{preview_small}");
    }

    /// Results footer names only the rule ID and its position in the
    /// filtered list: no coverage count that could contradict the partial
    /// headline. Covers both the FAIL + SKIP fixture and a 16-rule partial
    /// list.
    #[test]
    fn results_footer_shows_only_id_and_position() {
        let mut app = fixture_app();
        app.screen = Screen::Results;
        for (width, height) in [(80, 24), (120, 36)] {
            let text = render_to_text(&mut app, width, height);
            assert!(
                text.contains("1 fail · 1 skipped · 1 of 2 checked"),
                "{text}"
            );
            assert!(text.contains("ssh.hardening  1/2"), "{text}");
            assert!(
                !text.contains("audited"),
                "footer must not repeat coverage: {text}"
            );
            assert!(!text.contains("2 audited"), "{text}");
        }
        app.results.cursor = 1;
        let text = render_to_text(&mut app, 80, 24);
        assert!(text.contains("banner.legal  2/2"), "{text}");
        assert!(!text.contains("audited"), "{text}");

        // Partial real-shaped list: 1 pass and 15 skipped must still read
        // only ID and position, never a contradictory ``16 audited``.
        let mut partial = fixture_app();
        let mut rows = Vec::new();
        for i in 0..16 {
            let mut row = partial.rules.rows[0].clone();
            row.id = format!("rule{i}.check");
            row.title = format!("Rule {i}");
            row.status = Some(if i == 0 {
                adarga_core::RuleStatus::Pass
            } else {
                adarga_core::RuleStatus::Skipped
            });
            row.message = "requires root; re-run as root".to_string();
            rows.push(row);
        }
        partial.rules.rows = rows;
        partial.overview.counts = adarga_core::StatusCounts {
            pass: 1,
            fixed: 0,
            failed: 0,
            skipped: 15,
            error: 0,
            planned: 0,
        };
        partial.results.filter = super::model::ResultsFilter::All;
        partial.screen = Screen::Results;
        let text = render_to_text(&mut partial, 120, 36);
        assert!(text.contains("Partial audit · 1 of 16 checked"), "{text}");
        assert!(text.contains("rule1.check  1/16"), "{text}");
        assert!(!text.contains("audited"), "{text}");
    }

    /// The apply confirmation never promises a generic rollback; it reads
    /// the metadata of the real scope and warns visibly of manual rollback,
    /// including mixed selections and unknown metadata, keeping title/ID,
    /// warning and cancel visible at 80x24 and 120x36.
    #[test]
    fn apply_confirmation_warns_manual_rollback_from_scope_metadata() {
        let mut app = fixture_app();
        app.rules
            .rows
            .push(firewall_row(adarga_core::RuleStatus::Skipped));

        // Single UFW rule: manual rollback warning, no generic promise.
        let ufw = Confirm::Apply(vec!["firewall.ufw".to_string()]);
        let (text, title) = super::render::confirm_view(&app, &ufw);
        assert!(title.contains("Confirm apply"), "{title}");
        assert!(
            text.contains("firewall.ufw — Perimeter firewall (UFW)"),
            "{text}"
        );
        assert!(text.contains("Manual rollback required"), "{text}");
        assert!(!text.contains("rollback is available"), "{text}");
        assert!(!text.contains("Run history"), "{text}");
        for (w, h) in [(80u16, 24u16), (120, 36)] {
            app.confirm = Some(ufw.clone());
            let screen = render_to_text(&mut app, w, h);
            assert!(screen.contains("Confirm apply"), "{w}x{h}: {screen}");
            assert!(
                screen.contains("firewall.ufw — Perimeter firewall (UFW)"),
                "{w}x{h}: {screen}"
            );
            assert!(
                screen.contains("Manual rollback required"),
                "{w}x{h}: {screen}"
            );
            assert!(screen.contains("No (n · esc)"), "{w}x{h}: {screen}");
            assert!(
                !screen.contains("rollback is available"),
                "{w}x{h}: {screen}"
            );
        }

        // Mixed selection: the manual rule is warned and the reversible one
        // stays explicitly supported instead of a blanket promise.
        let mixed = Confirm::Apply(vec![
            "ssh.hardening".to_string(),
            "firewall.ufw".to_string(),
        ]);
        let (text, _) = super::render::confirm_view(&app, &mixed);
        assert!(text.contains("Apply 2 rules?"), "{text}");
        assert!(
            text.contains("Manual rollback required: firewall.ufw"),
            "{text}"
        );
        assert!(
            text.contains("Rollback supported: ssh.hardening."),
            "{text}"
        );
        assert!(!text.contains("rollback is available"), "{text}");
        app.confirm = Some(mixed);
        let screen = render_to_text(&mut app, 80, 24);
        assert!(
            screen.contains("Manual rollback required: firewall.ufw"),
            "{screen}"
        );
        assert!(screen.contains("No (n · esc)"), "{screen}");

        // Unknown rule metadata: conservative wording, never a promise.
        let unknown = Confirm::Apply(vec!["mystery.rule".to_string()]);
        let (text, _) = super::render::confirm_view(&app, &unknown);
        assert!(
            text.contains("Rollback not confirmed for mystery.rule"),
            "{text}"
        );
        assert!(!text.contains("Rollback supported"), "{text}");
        assert!(!text.contains("rollback is available"), "{text}");
        app.confirm = Some(unknown);
        let screen = render_to_text(&mut app, 80, 24);
        assert!(
            screen.contains("Rollback not confirmed for mystery.rule"),
            "{screen}"
        );
        assert!(screen.contains("No (n · esc)"), "{screen}");

        // Fully reversible selection: still no generic rollback promise.
        let reversible = Confirm::Apply(vec!["ssh.hardening".to_string()]);
        let (text, _) = super::render::confirm_view(&app, &reversible);
        assert!(!text.contains("rollback is available"), "{text}");
        assert!(!text.contains("Manual rollback required"), "{text}");
    }

    /// Side summary at 120 columns lists manual rollback before the
    /// planned change and never a literal template.
    #[test]
    fn wide_side_detail_marks_manual_rollback_and_human_changes() {
        let mut app = fixture_app();
        app.rules
            .rows
            .push(firewall_row(adarga_core::RuleStatus::Skipped));
        app.rules.rows.swap(0, 1);
        // Results sort problems first; ssh (FAIL) is row 0 and the
        // firewall (SKIP) side summary is row 1.
        app.results.cursor = 1;
        app.screen = Screen::Results;
        let text = render_to_text(&mut app, 120, 36);
        assert!(!text.contains("{{"), "{text}");
        assert!(!text.contains("allow in on"), "{text}");
        let rollback = text
            .find("Manual rollback required")
            .unwrap_or_else(|| panic!("{text}"));
        let planned = text.find("Planned:").unwrap_or_else(|| panic!("{text}"));
        assert!(rollback < planned, "warning before changes: {text}");
    }

    #[test]
    fn small_terminal_shows_minimum_size_message() {
        let mut app = fixture_app();
        let text = render_to_text(&mut app, 40, 10);
        assert!(text.contains("terminal too small"), "{text}");
    }

    #[test]
    fn footer_key_hints_render_on_every_screen() {
        for screen in [
            Screen::Home,
            Screen::Results,
            Screen::Rules,
            Screen::Details("ssh.hardening".to_string()),
            Screen::Preview("ssh.hardening".to_string()),
            Screen::Runs,
            Screen::System,
        ] {
            let mut app = fixture_app();
            app.screen = screen.clone();
            let text = render_to_text(&mut app, 120, 30);
            assert!(
                text.contains("? Help"),
                "{screen:?} footer missing help hint: {text}"
            );
        }
    }

    /// The Home footer names `q Quit`; `q` exits from Home.
    #[test]
    fn home_footer_names_quit() {
        let mut app = fixture_app();
        app.screen = Screen::Home;
        let text = render_to_text(&mut app, 80, 24);
        assert!(text.contains("q Quit"), "{text}");
    }

    /// Documentation capture (S16, S23): renders the main screens to
    /// text files under `docs/screens/` when run with
    /// `ADARGA_CAPTURE_SCREENS=1`. A normal test run never writes into
    /// the repository.
    #[test]
    fn capture_screens_for_docs() {
        if std::env::var("ADARGA_CAPTURE_SCREENS").is_err() {
            return;
        }
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/screens");
        std::fs::create_dir_all(&root).expect("create docs/screens");
        let write = |name: &str, screen: Screen, width: u16, height: u16| {
            let mut app = fixture_app();
            app.screen = screen;
            let text = render_to_text(&mut app, width, height);
            std::fs::write(root.join(name), text).expect("write screen capture");
        };
        write("home.txt", Screen::Home, 100, 28);
        write("results.txt", Screen::Results, 100, 28);
        write("rules.txt", Screen::Rules, 100, 28);
        write(
            "rule-details.txt",
            Screen::Details("ssh.hardening".to_string()),
            100,
            28,
        );
        write(
            "preview.txt",
            Screen::Preview("ssh.hardening".to_string()),
            100,
            28,
        );
        write("runs.txt", Screen::Runs, 100, 28);
        write("system.txt", Screen::System, 100, 28);
    }

    /// Deterministic fixture captures (one FAIL rule plus one SKIP rule)
    /// that show the issues state a real unprivileged host cannot produce.
    /// Written only when run with `ADARGA_CAPTURE_FIXTURES=1`.
    #[test]
    fn capture_fixtures_for_docs() {
        if std::env::var("ADARGA_CAPTURE_FIXTURES").is_err() {
            return;
        }
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../docs/captures/verified/fixture");
        std::fs::create_dir_all(&root).expect("create fixture capture dir");
        let write = |name: &str, setup: &dyn Fn(&mut App)| {
            let mut app = fixture_app();
            setup(&mut app);
            let text = render_to_text(&mut app, 100, 28);
            std::fs::write(root.join(name), format!("{text}\n")).expect("write fixture capture");
        };
        let write_sized = |name: &str, width: u16, height: u16, setup: &dyn Fn(&mut App)| {
            let mut app = fixture_app();
            setup(&mut app);
            let text = render_to_text(&mut app, width, height);
            std::fs::write(root.join(name), format!("{text}\n")).expect("write fixture capture");
        };
        write("01-home.txt", &|app| {
            app.screen = Screen::Home;
        });
        write("02-results-with-failures.txt", &|app| {
            app.results.filter = super::model::ResultsFilter::Issues;
            app.screen = Screen::Results;
        });
        write("03-details-with-failure.txt", &|app| {
            app.screen = Screen::Details("ssh.hardening".to_string());
        });
        write("04-preview.txt", &|app| {
            app.screen = Screen::Preview("ssh.hardening".to_string());
        });
        write("05-apply-confirm.txt", &|app| {
            app.screen = Screen::Details("ssh.hardening".to_string());
            app.confirm = Some(Confirm::Apply(vec!["ssh.hardening".to_string()]));
        });
        write_sized("02-results-with-failures-80x24.txt", 80, 24, &|app| {
            app.results.filter = super::model::ResultsFilter::Issues;
            app.screen = Screen::Results;
        });
        write_sized("02-results-fail-and-skipped-80x24.txt", 80, 24, &|app| {
            app.screen = Screen::Results;
        });
        write_sized("03-details-with-failure-80x24.txt", 80, 24, &|app| {
            app.screen = Screen::Details("ssh.hardening".to_string());
        });
    }
}
