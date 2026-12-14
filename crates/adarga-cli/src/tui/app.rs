// SPDX-License-Identifier: Apache-2.0
//! Panel state machine: screens, key handling and the background engine
//! task state. Pure state — no terminal I/O happens here.

use crate::tui::model::{OverviewModel, ProgressModel, RulesModel, RunsModel};

/// Which screen is focused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Screen {
    Overview,
    Rules,
    Details(String),
    Runs,
}

/// A background engine task in flight (the thread reports through a
/// channel; see `mod.rs`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EngineTask {
    /// Read-only audit of the whole profile.
    Audit,
    /// Apply the selected rule ids (after confirmation).
    Apply(Vec<String>),
    /// Roll back a recorded run (after confirmation).
    Rollback(String),
}

/// What the engine thread reports back.
#[derive(Debug, Clone)]
pub enum EngineMsg {
    Progress(adarga_core::ProgressEvent),
    AuditDone(adarga_core::AuditOutcome),
    ApplyDone(adarga_core::ApplyOutcome),
    RollbackDone(Vec<(String, adarga_core::RollbackOutcome, Vec<String>)>),
    Failed(String),
}

/// Pending confirmation dialog.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Confirm {
    Apply(Vec<String>),
    Rollback(String),
    /// Quit confirmation while the engine is busy (Ctrl-C path).
    Quit,
}

/// Whether the text filter is receiving input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InputMode {
    Normal,
    Filtering,
}

/// Top-level panel state.
pub struct App {
    pub screen: Screen,
    pub previous_screen: Option<Screen>,
    pub overview: OverviewModel,
    pub rules: RulesModel,
    pub runs: RunsModel,
    pub input_mode: InputMode,
    pub show_help: bool,
    pub confirm: Option<Confirm>,
    pub task: Option<EngineTask>,
    pub progress: ProgressModel,
    /// Result records of the last finished apply (for the result table).
    pub apply_results: Vec<adarga_core::RuleRecord>,
    /// Result rows of the last finished rollback.
    pub rollback_results: Vec<(String, adarga_core::RollbackOutcome, Vec<String>)>,
    /// Fatal engine error of the last task, if any.
    pub engine_error: Option<String>,
    /// Status message shown in the footer (e.g. "audit running...").
    pub status: String,
    pub should_quit: bool,
    pub profile: String,
}

impl App {
    pub fn new(
        overview: OverviewModel,
        rules: RulesModel,
        runs: RunsModel,
        profile: String,
    ) -> Self {
        Self {
            screen: Screen::Overview,
            previous_screen: None,
            overview,
            rules,
            runs,
            input_mode: InputMode::Normal,
            show_help: false,
            confirm: None,
            task: None,
            progress: ProgressModel::default(),
            apply_results: Vec::new(),
            rollback_results: Vec::new(),
            engine_error: None,
            status: "press `a` to run an audit, `?` for help".to_string(),
            should_quit: false,
            profile,
        }
    }

    pub fn busy(&self) -> bool {
        self.task.is_some()
    }

    pub fn go_back(&mut self) {
        if self.show_help {
            self.show_help = false;
            return;
        }
        if self.confirm.is_some() {
            self.confirm = None;
            return;
        }
        match std::mem::replace(&mut self.screen, Screen::Overview) {
            Screen::Overview => {
                if self.confirm.is_none() && !self.show_help {
                    self.should_quit = true;
                }
            }
            screen @ (Screen::Rules | Screen::Runs | Screen::Details(_)) => {
                self.screen = match &screen {
                    Screen::Details(_) => Screen::Rules,
                    _ => Screen::Overview,
                };
                self.previous_screen = Some(screen);
            }
        }
    }

    /// A worker thread panicked: surface the error and return the panel
    /// to idle instead of staying busy forever (finding 7).
    pub fn on_worker_panic(&mut self) {
        self.task = None;
        self.engine_error = Some(
            "the panel worker crashed; the run may still have completed — check `adarga verify` or the Runs screen".to_string(),
        );
        self.status = "worker crashed; panel reset to idle".to_string();
    }

    /// Handle one key press. Returns nothing; state changes only.
    pub fn on_key(&mut self, key: crate::tui::Key) {
        if self.input_mode == InputMode::Filtering {
            self.on_filter_key(key);
            return;
        }
        if self.show_help {
            // Any key closes the help overlay.
            self.show_help = false;
            return;
        }
        if let Some(confirm) = self.confirm.clone() {
            match key {
                crate::tui::Key::CtrlC => {
                    // Double Ctrl-C is the confirm: on the Quit dialog it
                    // confirms quitting (standard convention); on task
                    // dialogs it cancels the dialog safely.
                    self.confirm = None;
                    match confirm {
                        Confirm::Quit => self.should_quit = true,
                        _ => self.status = "cancelled; nothing was changed".to_string(),
                    }
                }
                crate::tui::Key::Char('y') | crate::tui::Key::Char('Y') => {
                    self.confirm = None;
                    // The caller launches the task; mark the intent here.
                    match confirm {
                        Confirm::Apply(ids) => self.request(EngineTask::Apply(ids)),
                        Confirm::Rollback(run_id) => self.request(EngineTask::Rollback(run_id)),
                        // The user confirmed quitting during a run: the
                        // run loop will join the worker before exiting so
                        // the manifest gets registered.
                        Confirm::Quit => self.should_quit = true,
                    }
                }
                // No (or esc) cancels: the safe default.
                crate::tui::Key::Char('n') | crate::tui::Key::Char('N') | crate::tui::Key::Esc => {
                    self.confirm = None
                }
                _ => {}
            }
            return;
        }
        match key {
            crate::tui::Key::CtrlC => self.request_quit(),
            crate::tui::Key::Char('q') => self.request_quit(),
            crate::tui::Key::Esc => {
                // Escape must not be able to quit the panel while the
                // engine is busy (finding 7): navigation only.
                if !self.busy() {
                    self.go_back();
                }
            }
            crate::tui::Key::Char('?') => self.show_help = true,
            _ => self.on_screen_key(key),
        }
    }

    /// Quit through the busy gate: while the engine runs, Ctrl-C (or `q`)
    /// asks for confirmation instead of killing the apply; when idle it
    /// quits directly. The terminal restore happens in the run loop's
    /// normal exit path (ratatui::run restore), so the terminal is
    /// restored on this path too (finding 1).
    fn request_quit(&mut self) {
        if self.busy() {
            if self.confirm.as_ref().map(|c| matches!(c, Confirm::Quit)) != Some(true) {
                self.confirm = Some(Confirm::Quit);
                self.status = "engine run in progress — press y to confirm quitting".to_string();
            }
            return;
        }
        self.should_quit = true;
    }

    fn on_filter_key(&mut self, key: crate::tui::Key) {
        match key {
            crate::tui::Key::Char(ch) => self.rules.filter.push_text(ch),
            crate::tui::Key::Backspace => self.rules.filter.pop_text(),
            crate::tui::Key::Esc => {
                self.rules.filter.text.clear();
                self.input_mode = InputMode::Normal;
            }
            crate::tui::Key::Enter => self.input_mode = InputMode::Normal,
            _ => {}
        }
    }

    fn on_screen_key(&mut self, key: crate::tui::Key) {
        if self.busy() {
            // During a run only navigation keys that cannot corrupt the
            // task are ignored; progress screens stay read-only.
            return;
        }
        // Navigation bar shortcuts work from any screen.
        match key {
            crate::tui::Key::Char('1') => {
                self.screen = Screen::Overview;
                return;
            }
            crate::tui::Key::Char('2') => {
                self.screen = Screen::Rules;
                return;
            }
            crate::tui::Key::Char('3') => {
                self.screen = Screen::Runs;
                return;
            }
            _ => {}
        }
        match &self.screen {
            Screen::Overview => self.on_overview_key(key),
            Screen::Rules => self.on_rules_key(key),
            Screen::Details(_) => self.on_details_key(key),
            Screen::Runs => self.on_runs_key(key),
        }
    }

    fn on_overview_key(&mut self, key: crate::tui::Key) {
        match key {
            crate::tui::Key::Char('a') => self.request(EngineTask::Audit),
            crate::tui::Key::Char('r') => self.screen = Screen::Rules,
            crate::tui::Key::Char('u') => self.screen = Screen::Runs,
            crate::tui::Key::Down | crate::tui::Key::Char('j') => {
                self.screen = Screen::Rules;
            }
            _ => {}
        }
    }

    fn on_rules_key(&mut self, key: crate::tui::Key) {
        match key {
            crate::tui::Key::Up | crate::tui::Key::Char('k') => self.rules.move_cursor(-1),
            crate::tui::Key::Down | crate::tui::Key::Char('j') => self.rules.move_cursor(1),
            crate::tui::Key::Char('/') => self.input_mode = InputMode::Filtering,
            crate::tui::Key::Tab => self.rules.cycle_category(),
            crate::tui::Key::Char(' ') => self.rules.toggle_selected(),
            crate::tui::Key::Enter => {
                if let Some(row) = self.rules.focused() {
                    self.screen = Screen::Details(row.id.clone());
                }
            }
            crate::tui::Key::Char('a') => {
                let ids = self.rules.selected_ids();
                if ids.is_empty() {
                    self.status = "select rules with `space` before applying".to_string();
                } else {
                    self.confirm = Some(Confirm::Apply(ids));
                }
            }
            _ => {}
        }
    }

    fn on_details_key(&mut self, key: crate::tui::Key) {
        match key {
            crate::tui::Key::Up | crate::tui::Key::Char('k') => self.rules.move_cursor(-1),
            crate::tui::Key::Down | crate::tui::Key::Char('j') => self.rules.move_cursor(1),
            crate::tui::Key::Enter | crate::tui::Key::Esc => self.go_back(),
            _ => {}
        }
    }

    fn on_runs_key(&mut self, key: crate::tui::Key) {
        match key {
            crate::tui::Key::Up | crate::tui::Key::Char('k') => self.runs.move_cursor(-1),
            crate::tui::Key::Down | crate::tui::Key::Char('j') => self.runs.move_cursor(1),
            crate::tui::Key::Enter => {
                if let Some(run) = self.runs.focused() {
                    if run.rolled_back {
                        self.status = format!("run {} was already rolled back", run.run_id);
                    } else {
                        self.confirm = Some(Confirm::Rollback(run.run_id.clone()));
                    }
                }
            }
            _ => {}
        }
    }

    /// Queue an engine task; the run loop launches the thread.
    pub(crate) fn request(&mut self, task: EngineTask) {
        let (kind, total) = match &task {
            EngineTask::Audit => ("audit", self.rules.rows.len()),
            EngineTask::Apply(ids) => ("apply", ids.len()),
            EngineTask::Rollback(_) => ("rollback", 1),
        };
        self.progress = ProgressModel::new(total);
        self.apply_results.clear();
        self.rollback_results.clear();
        self.engine_error = None;
        self.status = format!("{kind} running...");
        self.task = Some(task);
    }

    /// Feed one engine message into the state.
    pub fn on_engine_msg(&mut self, msg: EngineMsg) {
        match msg {
            EngineMsg::Progress(event) => self.progress.observe(&event),
            EngineMsg::AuditDone(outcome) => {
                self.rules.apply_audit(&outcome.records);
                self.overview.counts = self.rules.status_counts();
                self.overview.audited = true;
                let counts = self.overview.counts;
                self.status = format!(
                    "audit done: {} pass, {} fail, {} skipped",
                    counts.pass, counts.failed, counts.skipped
                );
                self.task = None;
                self.progress.entries.clear();
            }
            EngineMsg::ApplyDone(outcome) => {
                self.rules.apply_audit(&outcome.records);
                self.overview.counts = self.rules.status_counts();
                self.apply_results = outcome.records.clone();
                let failed = outcome.any_failed();
                let run_id = outcome.run_id.clone().unwrap_or_default();
                self.status = format!(
                    "apply done (run {run_id}): {}",
                    if failed {
                        "some rules failed"
                    } else {
                        "all rules verified"
                    }
                );
                self.task = None;
                self.progress.entries.clear();
            }
            EngineMsg::RollbackDone(results) => {
                self.rollback_results = results;
                self.status = "rollback done".to_string();
                self.task = None;
                // Run summaries changed; the caller refreshes them.
            }
            EngineMsg::Failed(error) => {
                self.engine_error = Some(error.clone());
                self.status = format!("engine error: {error}");
                self.task = None;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tui::model::{RuleRow, RunSummary};

    fn make_app() -> App {
        let rows = vec![RuleRow {
            id: "ssh.hardening".to_string(),
            title: "SSH".to_string(),
            category: "ssh".to_string(),
            severity: "high".to_string(),
            ens: String::new(),
            cis: String::new(),
            ccn_stic: String::new(),
            description: "d".to_string(),
            has_remediation: true,
            status: None,
            message: String::new(),
        }];
        App::new(
            OverviewModel::default(),
            RulesModel::new(rows),
            RunsModel::default(),
            "base".to_string(),
        )
    }

    fn key(ch: char) -> crate::tui::Key {
        crate::tui::Key::Char(ch)
    }

    #[test]
    fn keys_navigate_between_screens() {
        let mut app = make_app();
        assert_eq!(app.screen, Screen::Overview);
        app.on_key(key('r'));
        assert_eq!(app.screen, Screen::Rules);
        app.on_key(crate::tui::Key::Enter);
        assert_eq!(app.screen, Screen::Details("ssh.hardening".to_string()));
        app.on_key(crate::tui::Key::Esc);
        assert_eq!(app.screen, Screen::Rules);
        app.on_key(crate::tui::Key::Esc);
        assert_eq!(app.screen, Screen::Overview);
        app.on_key(key('u'));
        assert_eq!(app.screen, Screen::Runs);
    }

    #[test]
    fn filter_mode_captures_keys_and_esc_exits() {
        let mut app = make_app();
        app.on_key(key('r'));
        app.on_key(key('/'));
        assert_eq!(app.input_mode, InputMode::Filtering);
        app.on_key(key('s'));
        app.on_key(key('s'));
        app.on_key(key('h'));
        assert_eq!(app.rules.filter.text, "ssh");
        app.on_key(crate::tui::Key::Backspace);
        assert_eq!(app.rules.filter.text, "ss");
        app.on_key(crate::tui::Key::Esc);
        assert_eq!(app.rules.filter.text, "");
        assert_eq!(app.input_mode, InputMode::Normal);
    }

    #[test]
    fn space_selects_and_apply_requires_confirmation() {
        let mut app = make_app();
        app.on_key(key('r'));
        app.on_key(crate::tui::Key::Char(' '));
        assert_eq!(app.rules.selected_ids(), vec!["ssh.hardening"]);
        app.on_key(key('a'));
        assert_eq!(
            app.confirm,
            Some(Confirm::Apply(vec!["ssh.hardening".to_string()]))
        );
        // Not started yet: the confirmation gate.
        assert_eq!(app.task, None);
        app.on_key(key('y'));
        assert_eq!(
            app.task,
            Some(EngineTask::Apply(vec!["ssh.hardening".to_string()]))
        );
        assert_eq!(app.progress.total, 1);
    }

    #[test]
    fn apply_without_selection_shows_status() {
        let mut app = make_app();
        app.on_key(key('r'));
        app.on_key(key('a'));
        assert_eq!(app.task, None);
        assert!(app.status.contains("select rules"));
    }

    #[test]
    fn busy_app_ignores_screen_keys() {
        let mut app = make_app();
        app.request(EngineTask::Audit);
        app.on_key(key('r'));
        assert_eq!(app.screen, Screen::Overview, "busy app must not navigate");
        app.on_engine_msg(EngineMsg::AuditDone(adarga_core::AuditOutcome {
            profile: "base".to_string(),
            records: vec![],
        }));
        assert_eq!(app.task, None);
        assert!(app.overview.audited);
    }

    #[test]
    fn help_overlay_closes_on_any_key() {
        let mut app = make_app();
        app.on_key(key('?'));
        assert!(app.show_help);
        app.on_key(key('x'));
        assert!(!app.show_help);
    }

    #[test]
    fn quit_is_blocked_while_busy() {
        let mut app = make_app();
        app.request(EngineTask::Audit);
        // `q` and Ctrl-C while busy ask for confirmation instead of
        // quitting outright (finding 1, finding 7).
        app.on_key(key('q'));
        assert!(!app.should_quit);
        assert_eq!(app.confirm, Some(Confirm::Quit));
        // Ctrl-C on the dialog confirms the quit.
        app.on_key(crate::tui::Key::CtrlC);
        assert!(app.should_quit, "confirmed quit during a run");

        // Once the engine finished, quitting is direct.
        let mut idle = make_app();
        idle.request(EngineTask::Audit);
        idle.on_engine_msg(EngineMsg::Failed("boom".to_string()));
        assert_eq!(idle.task, None);
        assert!(idle.engine_error.as_deref().unwrap().contains("boom"));
        idle.on_key(key('q'));
        assert!(idle.should_quit);
    }

    #[test]
    fn escape_cannot_quit_or_navigate_while_busy() {
        let mut app = make_app();
        app.screen = Screen::Rules;
        app.request(EngineTask::Audit);
        app.on_key(crate::tui::Key::Esc);
        assert_eq!(app.screen, Screen::Rules, "escape must be inert while busy");
        assert!(!app.should_quit);
    }

    #[test]
    fn worker_panic_returns_panel_to_idle() {
        let mut app = make_app();
        app.request(EngineTask::Audit);
        app.on_worker_panic();
        assert_eq!(app.task, None);
        assert!(app.engine_error.is_some());
        assert!(app.status.contains("crashed"));
        // The panel is interactive again.
        app.on_key(key('r'));
        assert_eq!(app.screen, Screen::Rules);
    }

    #[test]
    fn runs_screen_confirm_rolls_back() {
        let mut app = make_app();
        app.runs.runs = vec![RunSummary {
            run_id: "20260101".to_string(),
            started_at: String::new(),
            profile: "base".to_string(),
            dry_run: false,
            rolled_back: false,
            counts: Default::default(),
            applied_rule_ids: vec![],
        }];
        app.on_key(key('u'));
        app.on_key(crate::tui::Key::Enter);
        assert_eq!(app.confirm, Some(Confirm::Rollback("20260101".to_string())));
        app.on_key(key('y'));
        assert_eq!(app.task, Some(EngineTask::Rollback("20260101".to_string())));
    }

    #[test]
    fn already_rolled_back_run_is_refused() {
        let mut app = make_app();
        app.runs.runs = vec![RunSummary {
            run_id: "r1".to_string(),
            started_at: String::new(),
            profile: "base".to_string(),
            dry_run: false,
            rolled_back: true,
            counts: Default::default(),
            applied_rule_ids: vec![],
        }];
        app.on_key(key('u'));
        app.on_key(crate::tui::Key::Enter);
        assert_eq!(app.confirm, None);
        assert!(app.status.contains("already rolled back"));
    }
}
