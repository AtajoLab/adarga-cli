// SPDX-License-Identifier: Apache-2.0
//! The full-screen panel (`adarga` with no arguments, or `adarga tui`).
//!
//! Runs the real engine on a worker thread that reports through an mpsc
//! channel (S12); the UI thread only polls crossterm events, drains the
//! channel and draws.

mod app;
mod model;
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
        .map(|rule| model::RuleRow::from_rule(rule, None, String::new()))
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
            Screen::Overview,
            Screen::Rules,
            Screen::Details("ssh.hardening".to_string()),
            Screen::Runs,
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
    fn small_terminal_shows_minimum_size_message() {
        let mut app = fixture_app();
        let text = render_to_text(&mut app, 40, 10);
        assert!(text.contains("terminal too small"), "{text}");
    }

    #[test]
    fn footer_key_hints_render_on_every_screen() {
        for screen in [
            Screen::Overview,
            Screen::Rules,
            Screen::Details("ssh.hardening".to_string()),
            Screen::Runs,
        ] {
            let mut app = fixture_app();
            app.screen = screen.clone();
            let text = render_to_text(&mut app, 120, 30);
            assert!(
                text.contains("?: help"),
                "{screen:?} footer missing help hint"
            );
            assert!(
                text.contains("q: quit"),
                "{screen:?} footer missing quit hint"
            );
        }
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
        write("overview.txt", Screen::Overview, 100, 28);
        write("rules.txt", Screen::Rules, 100, 28);
        write(
            "rule-details.txt",
            Screen::Details("ssh.hardening".to_string()),
            100,
            28,
        );
        write("runs.txt", Screen::Runs, 100, 28);
    }
}
