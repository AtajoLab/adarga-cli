// SPDX-License-Identifier: Apache-2.0
//! Panel state machine: screens, key handling and the background engine
//! task state. Pure state — no terminal I/O happens here.
//!
//! Navigation is by depth (Home → Results/Rules/Runs/System → Details →
//! Preview); Escape steps back one level and always preserves selection,
//! cursor position and filters, because those live here in the models.

use crate::tui::model::{
    OverviewModel, ProgressModel, ResultsFilter, ResultsModel, RulesModel, RunsModel,
};

/// Which screen is focused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Screen {
    Home,
    Results,
    Rules,
    Details(String),
    Preview(String),
    Runs,
    System,
}

/// The choices on the Home menu, in display order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HomeAction {
    ViewResults,
    RunAudit,
    BrowseRules,
    RunHistory,
    SystemDetails,
}

/// One Home menu entry: its action, label and optional subtitle.
pub struct HomeItem {
    pub action: HomeAction,
    pub label: &'static str,
    pub subtitle: Option<String>,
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
    /// The screen the current Details was opened from (Results or Rules),
    /// so Escape from Preview → Details → back works without losing it.
    pub details_parent: Option<Screen>,
    pub overview: OverviewModel,
    pub rules: RulesModel,
    pub runs: RunsModel,
    pub results: ResultsModel,
    pub home_cursor: usize,
    /// Vertical scroll offsets for the Detail and Preview screens.
    pub detail_scroll: usize,
    pub preview_scroll: usize,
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
            screen: Screen::Home,
            previous_screen: None,
            details_parent: None,
            overview,
            rules,
            runs,
            results: ResultsModel::default(),
            home_cursor: 0,
            detail_scroll: 0,
            preview_scroll: 0,
            input_mode: InputMode::Normal,
            show_help: false,
            confirm: None,
            task: None,
            progress: ProgressModel::default(),
            apply_results: Vec::new(),
            rollback_results: Vec::new(),
            engine_error: None,
            status: "ready".to_string(),
            should_quit: false,
            profile,
        }
    }

    pub fn busy(&self) -> bool {
        self.task.is_some()
    }

    /// Whether an audit has produced results for this session.
    pub fn audited(&self) -> bool {
        self.overview.audited
    }

    /// The Home menu entries, in display order, with their subtitles.
    pub fn home_menu(&self) -> Vec<HomeItem> {
        let mut items = Vec::new();
        if self.audited() {
            let counts = self.overview.counts;
            items.push(HomeItem {
                action: HomeAction::ViewResults,
                label: "View results",
                subtitle: Some(crate::tui::model::audit_home_subtitle(
                    &counts,
                    self.rules.rows.len(),
                )),
            });
            items.push(HomeItem {
                action: HomeAction::RunAudit,
                label: "Run audit again",
                subtitle: Some("Read-only · No changes".to_string()),
            });
        } else {
            items.push(HomeItem {
                action: HomeAction::RunAudit,
                label: "Run audit",
                subtitle: Some(format!(
                    "Read-only · Checks {} rules · No changes",
                    self.rules.rows.len()
                )),
            });
        }
        items.push(HomeItem {
            action: HomeAction::BrowseRules,
            label: "Browse rules",
            subtitle: None,
        });
        items.push(HomeItem {
            action: HomeAction::RunHistory,
            label: "Run history",
            subtitle: None,
        });
        items.push(HomeItem {
            action: HomeAction::SystemDetails,
            label: "System details",
            subtitle: None,
        });
        items
    }

    /// Activate a Home menu entry.
    fn activate_home(&mut self, action: HomeAction) {
        match action {
            HomeAction::ViewResults => {
                self.previous_screen = Some(Screen::Home);
                self.screen = Screen::Results;
            }
            HomeAction::RunAudit => self.request(EngineTask::Audit),
            HomeAction::BrowseRules => {
                self.previous_screen = Some(Screen::Home);
                self.screen = Screen::Rules;
            }
            HomeAction::RunHistory => {
                self.previous_screen = Some(Screen::Home);
                self.screen = Screen::Runs;
            }
            HomeAction::SystemDetails => {
                self.previous_screen = Some(Screen::Home);
                self.screen = Screen::System;
            }
        }
    }

    /// Step back one level (Escape). Always preserves selection, position
    /// and filter because the models are not touched here.
    pub fn go_back(&mut self) {
        if self.show_help {
            self.show_help = false;
            return;
        }
        if self.confirm.is_some() {
            self.confirm = None;
            return;
        }
        match self.screen.clone() {
            Screen::Home => self.should_quit = true,
            Screen::Details(_) => {
                let parent = self.details_parent.clone().unwrap_or(Screen::Results);
                self.screen = parent;
                self.details_parent = None;
                self.detail_scroll = 0;
            }
            Screen::Preview(id) => {
                self.screen = Screen::Details(id);
                self.previous_screen = self.details_parent.clone();
                self.preview_scroll = 0;
            }
            Screen::Results | Screen::Rules | Screen::Runs | Screen::System => {
                self.screen = Screen::Home;
                self.previous_screen = None;
                self.input_mode = InputMode::Normal;
            }
        }
    }

    /// A worker thread panicked: surface the error and return the panel
    /// to idle instead of staying busy forever (finding 7).
    pub fn on_worker_panic(&mut self) {
        self.task = None;
        self.engine_error = Some(
            "the panel worker crashed; the run may still have completed — check `adarga verify` or the Run history".to_string(),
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
                    self.confirm = None;
                    match confirm {
                        Confirm::Quit => self.should_quit = true,
                        _ => self.status = "cancelled; nothing was changed".to_string(),
                    }
                }
                crate::tui::Key::Char('y') | crate::tui::Key::Char('Y') => {
                    self.confirm = None;
                    match confirm {
                        Confirm::Apply(ids) => self.request(EngineTask::Apply(ids)),
                        Confirm::Rollback(run_id) => self.request(EngineTask::Rollback(run_id)),
                        Confirm::Quit => self.should_quit = true,
                    }
                }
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
    /// quits directly.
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
        match &self.screen {
            Screen::Home => self.on_home_key(key),
            Screen::Results => self.on_results_key(key),
            Screen::Rules => self.on_rules_key(key),
            Screen::Details(_) => self.on_details_key(key),
            Screen::Preview(_) => self.on_preview_key(key),
            Screen::Runs => self.on_runs_key(key),
            Screen::System => self.on_system_key(key),
        }
    }

    fn on_home_key(&mut self, key: crate::tui::Key) {
        let menu = self.home_menu();
        match key {
            crate::tui::Key::Up | crate::tui::Key::Char('k') => {
                self.home_cursor = self.home_cursor.saturating_sub(1);
            }
            crate::tui::Key::Down | crate::tui::Key::Char('j') => {
                if self.home_cursor + 1 < menu.len() {
                    self.home_cursor += 1;
                }
            }
            crate::tui::Key::Enter => {
                if let Some(item) = menu.get(self.home_cursor) {
                    let action = item.action;
                    self.activate_home(action);
                }
            }
            // Compatible shortcuts from the previous panel.
            crate::tui::Key::Char('a') => self.request(EngineTask::Audit),
            crate::tui::Key::Char('r') => {
                self.previous_screen = Some(Screen::Home);
                self.screen = Screen::Rules;
            }
            crate::tui::Key::Char('u') => {
                self.previous_screen = Some(Screen::Home);
                self.screen = Screen::Runs;
            }
            crate::tui::Key::Char('1') => self.activate_home(if self.audited() {
                HomeAction::ViewResults
            } else {
                HomeAction::RunAudit
            }),
            crate::tui::Key::Char('2') => self.activate_home(HomeAction::BrowseRules),
            crate::tui::Key::Char('3') => self.activate_home(HomeAction::RunHistory),
            _ => {}
        }
    }

    fn on_results_key(&mut self, key: crate::tui::Key) {
        let len = self.results.visible(&self.rules.rows).len();
        match key {
            crate::tui::Key::Up | crate::tui::Key::Char('k') => {
                self.results.move_cursor(-1, len);
            }
            crate::tui::Key::Down | crate::tui::Key::Char('j') => {
                self.results.move_cursor(1, len);
            }
            crate::tui::Key::Enter => {
                if let Some(row) = self.results.focused(&self.rules.rows) {
                    self.details_parent = Some(Screen::Results);
                    self.previous_screen = Some(Screen::Results);
                    self.detail_scroll = 0;
                    self.screen = Screen::Details(row.id.clone());
                }
            }
            crate::tui::Key::Tab => {
                self.results.filter = match self.results.filter {
                    ResultsFilter::Issues => ResultsFilter::All,
                    ResultsFilter::All => ResultsFilter::Issues,
                };
                self.results.cursor = 0;
            }
            crate::tui::Key::Char(' ') => self.rules.toggle_selected(),
            crate::tui::Key::Char('a') => self.request_apply_selection(),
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
                    self.details_parent = Some(Screen::Rules);
                    self.previous_screen = Some(Screen::Rules);
                    self.detail_scroll = 0;
                    self.screen = Screen::Details(row.id.clone());
                }
            }
            crate::tui::Key::Char('a') => self.request_apply_selection(),
            _ => {}
        }
    }

    fn on_details_key(&mut self, key: crate::tui::Key) {
        let Some(id) = self.details_id() else { return };
        match key {
            crate::tui::Key::Up | crate::tui::Key::Char('k') => {
                self.detail_scroll = self.detail_scroll.saturating_sub(1);
            }
            crate::tui::Key::Down | crate::tui::Key::Char('j') => {
                self.detail_scroll = self.detail_scroll.saturating_add(1);
            }
            crate::tui::Key::Char('p') => {
                let row = self.rules.rows.iter().find(|r| r.id == id);
                if let Some(row) = row {
                    if row.has_remediation {
                        self.previous_screen = Some(Screen::Details(id.clone()));
                        self.preview_scroll = 0;
                        self.screen = Screen::Preview(id.clone());
                    } else {
                        self.status = format!("{} is audit-only; nothing to preview", row.id);
                    }
                }
            }
            // Apply this single rule, with an explicit confirmation.
            crate::tui::Key::Char('a') => {
                self.confirm = Some(Confirm::Apply(vec![id]));
            }
            _ => {}
        }
    }

    fn on_preview_key(&mut self, key: crate::tui::Key) {
        let Some(id) = self.preview_id() else { return };
        match key {
            crate::tui::Key::Up | crate::tui::Key::Char('k') => {
                self.preview_scroll = self.preview_scroll.saturating_sub(1);
            }
            crate::tui::Key::Down | crate::tui::Key::Char('j') => {
                self.preview_scroll = self.preview_scroll.saturating_add(1);
            }
            // Apply this rule (the engine applies the selected set).
            crate::tui::Key::Char('a') => {
                self.confirm = Some(Confirm::Apply(vec![id]));
            }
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

    fn on_system_key(&mut self, key: crate::tui::Key) {
        let _ = key; // System is a read-only scroll view; Up/Down handled globally.
    }

    /// The rule id of the current Details screen.
    fn details_id(&self) -> Option<String> {
        match &self.screen {
            Screen::Details(id) => Some(id.clone()),
            _ => None,
        }
    }

    /// The rule id of the current Preview screen.
    fn preview_id(&self) -> Option<String> {
        match &self.screen {
            Screen::Preview(id) => Some(id.clone()),
            _ => None,
        }
    }

    /// Queue an apply of the selected rules (Rules/Results); if nothing is
    /// selected, tell the user instead of applying anything.
    fn request_apply_selection(&mut self) {
        let ids = self.rules.selected_ids();
        if ids.is_empty() {
            self.status = "select rules with `space` before applying".to_string();
            return;
        }
        self.confirm = Some(Confirm::Apply(ids));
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
                // After an audit finishes, show the results immediately —
                // no extra key press (spec 3).
                self.task = None;
                self.progress.entries.clear();
                self.results.cursor = 0;
                let counts = self.overview.counts;
                self.results.filter = if counts.failed + counts.error > 0 {
                    ResultsFilter::Issues
                } else {
                    ResultsFilter::All
                };
                self.previous_screen = Some(Screen::Home);
                self.screen = Screen::Results;
                self.status = String::new();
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
                // Show the updated results.
                self.results.cursor = 0;
                let counts = self.overview.counts;
                self.results.filter = if counts.failed + counts.error > 0 {
                    ResultsFilter::Issues
                } else {
                    ResultsFilter::All
                };
                self.previous_screen = Some(Screen::Home);
                self.screen = Screen::Results;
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
            planned_changes: Vec::new(),
            rollback_note: None,
            requires_root: true,
            safe_in_container: true,
            rollback_supported: true,
            platform: None,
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

    fn audit_done(app: &mut App, statuses: &[adarga_core::RuleStatus]) {
        // Rebuild rows with the given statuses, then feed an audit outcome.
        let mut rows = Vec::new();
        for (i, status) in statuses.iter().enumerate() {
            let mut row = RuleRow {
                id: format!("rule.{i}"),
                title: format!("Title {i}"),
                category: "cat".to_string(),
                severity: if i == 0 {
                    "high".to_string()
                } else {
                    "low".to_string()
                },
                ens: String::new(),
                cis: String::new(),
                ccn_stic: String::new(),
                description: String::new(),
                has_remediation: true,
                status: Some(*status),
                message: String::new(),
                planned_changes: Vec::new(),
                rollback_note: None,
                requires_root: true,
                safe_in_container: true,
                rollback_supported: true,
                platform: None,
            };
            row.status = Some(*status);
            rows.push(row);
        }
        app.rules = RulesModel::new(rows);
        app.on_engine_msg(EngineMsg::AuditDone(adarga_core::AuditOutcome {
            profile: "base".to_string(),
            records: vec![],
        }));
    }

    #[test]
    fn enter_from_home_runs_audit_without_confirmation() {
        let mut app = make_app();
        assert_eq!(app.screen, Screen::Home);
        assert_eq!(app.home_menu()[0].action, HomeAction::RunAudit);
        app.on_key(crate::tui::Key::Enter);
        assert_eq!(app.task, Some(EngineTask::Audit));
        assert_eq!(app.confirm, None, "audit must not need confirmation");
    }

    #[test]
    fn audit_done_navigates_to_results() {
        let mut app = make_app();
        app.on_key(crate::tui::Key::Enter);
        app.on_engine_msg(EngineMsg::AuditDone(adarga_core::AuditOutcome {
            profile: "base".to_string(),
            records: vec![],
        }));
        assert_eq!(app.screen, Screen::Results);
        assert!(app.audited());
    }

    #[test]
    fn results_filter_selects_issues_when_problems_exist() {
        let mut app = make_app();
        audit_done(&mut app, &[adarga_core::RuleStatus::Failed]);
        assert_eq!(app.results.filter, ResultsFilter::Issues);
        // Tab toggles to All.
        app.on_key(crate::tui::Key::Tab);
        assert_eq!(app.results.filter, ResultsFilter::All);
    }

    #[test]
    fn results_filter_is_all_when_no_problems() {
        let mut app = make_app();
        audit_done(&mut app, &[adarga_core::RuleStatus::Pass]);
        assert_eq!(app.results.filter, ResultsFilter::All);
    }

    #[test]
    fn escape_preserves_position_and_filter() {
        let mut app = make_app();
        app.on_key(key('r'));
        assert_eq!(app.screen, Screen::Rules);
        app.on_key(crate::tui::Key::Down);
        let cursor = app.rules.cursor;
        app.on_key(crate::tui::Key::Enter);
        assert_eq!(app.screen, Screen::Details("ssh.hardening".to_string()));
        app.on_key(crate::tui::Key::Esc);
        assert_eq!(app.screen, Screen::Rules);
        assert_eq!(app.rules.cursor, cursor, "cursor must be preserved");
        app.on_key(crate::tui::Key::Esc);
        assert_eq!(app.screen, Screen::Home);
    }

    #[test]
    fn details_p_opens_preview_and_esc_returns() {
        let mut app = make_app();
        app.on_key(key('r'));
        app.on_key(crate::tui::Key::Enter);
        assert_eq!(app.screen, Screen::Details("ssh.hardening".to_string()));
        app.on_key(key('p'));
        assert_eq!(app.screen, Screen::Preview("ssh.hardening".to_string()));
        app.on_key(crate::tui::Key::Esc);
        assert_eq!(app.screen, Screen::Details("ssh.hardening".to_string()));
    }

    #[test]
    fn enter_on_details_never_applies() {
        let mut app = make_app();
        app.on_key(key('r'));
        app.on_key(crate::tui::Key::Enter);
        assert_eq!(app.screen, Screen::Details("ssh.hardening".to_string()));
        app.on_key(crate::tui::Key::Enter);
        assert_eq!(app.task, None, "Enter must never apply");
    }

    #[test]
    fn apply_requires_confirmation_and_cancel_default() {
        let mut app = make_app();
        app.on_key(key('r'));
        app.on_key(crate::tui::Key::Char(' '));
        app.on_key(key('a'));
        assert_eq!(
            app.confirm,
            Some(Confirm::Apply(vec!["ssh.hardening".to_string()]))
        );
        assert_eq!(app.task, None, "not started before confirmation");
        // Esc cancels before starting.
        app.on_key(crate::tui::Key::Esc);
        assert_eq!(app.confirm, None);
        assert_eq!(app.task, None);
    }

    #[test]
    fn busy_app_ignores_screen_keys() {
        let mut app = make_app();
        app.request(EngineTask::Audit);
        app.on_key(key('r'));
        assert_eq!(app.screen, Screen::Home, "busy app must not navigate");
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
        app.on_key(key('q'));
        assert!(!app.should_quit);
        assert_eq!(app.confirm, Some(Confirm::Quit));
        app.on_key(crate::tui::Key::CtrlC);
        assert!(app.should_quit, "confirmed quit during a run");

        let mut idle = make_app();
        idle.request(EngineTask::Audit);
        idle.on_engine_msg(EngineMsg::Failed("boom".to_string()));
        assert_eq!(idle.task, None);
        assert!(idle.engine_error.as_deref().unwrap().contains("boom"));
        idle.on_key(key('q'));
        assert!(idle.should_quit);
    }

    #[test]
    fn escape_cannot_navigate_while_busy() {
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

    #[test]
    fn preview_apply_confirms_exactly_the_previewed_rule() {
        let mut app = make_app();
        // Second rule, both selected, so a selection-scoped apply would show
        // up as a different confirmation scope than the previewed rule.
        let mut other = app.rules.rows[0].clone();
        other.id = "banner.legal".to_string();
        other.title = "Legal warning banner".to_string();
        app.rules.rows.push(other);
        app.rules.cursor = 0;
        app.rules.toggle_selected();
        app.rules.cursor = 1;
        app.rules.toggle_selected();
        app.rules.cursor = 0;
        app.on_key(key('r'));
        app.on_key(crate::tui::Key::Enter);
        assert_eq!(app.screen, Screen::Details("ssh.hardening".to_string()));
        app.on_key(key('p'));
        assert_eq!(app.screen, Screen::Preview("ssh.hardening".to_string()));
        app.on_key(key('a'));
        assert_eq!(
            app.confirm,
            Some(Confirm::Apply(vec!["ssh.hardening".to_string()])),
            "preview confirm must cover only the previewed rule"
        );
        assert_eq!(app.task, None, "confirmation never starts work by itself");
    }

    #[test]
    fn home_after_audit_leads_with_view_results() {
        let mut app = make_app();
        audit_done(&mut app, &[adarga_core::RuleStatus::Failed]);
        app.on_key(crate::tui::Key::Esc);
        assert_eq!(app.screen, Screen::Home);
        assert_eq!(app.home_menu()[0].action, HomeAction::ViewResults);
        assert_eq!(app.home_menu()[1].action, HomeAction::RunAudit);
    }
}
