// SPDX-License-Identifier: Apache-2.0
//! Pure view-models for the full-screen panel (S11-S13): everything the
//! screens render is computed here, in plain data, with no terminal or
//! ratatui types involved. Rendering only projects these models.

use std::collections::HashSet;

use adarga_core::{Rule, RuleRecord, RuleStatus, RunRecord, StatusCounts};

/// One row of the Rules screen.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleRow {
    pub id: String,
    pub title: String,
    pub category: String,
    pub severity: String,
    pub ens: String,
    pub cis: String,
    pub ccn_stic: String,
    pub description: String,
    /// Whether `adarga apply` can remediate this rule.
    pub has_remediation: bool,
    /// Last known audit result (`None` before the first audit).
    pub status: Option<RuleStatus>,
    /// Diagnostic message of the last audit.
    pub message: String,
}

impl RuleRow {
    pub fn from_rule(rule: &Rule, status: Option<RuleStatus>, message: String) -> Self {
        Self {
            id: rule.id.clone(),
            title: rule.title.clone(),
            category: rule.id.split('.').next().unwrap_or("other").to_string(),
            severity: rule.severity.as_str().to_string(),
            ens: rule.refs.ens.clone(),
            cis: rule.refs.cis.clone(),
            ccn_stic: rule.refs.ccn_stic.clone(),
            description: rule.description.clone(),
            has_remediation: rule.apply.is_some(),
            status,
            message,
        }
    }

    /// Short references line for list rows.
    pub fn refs_line(&self) -> String {
        let mut parts = Vec::new();
        if !self.ens.is_empty() {
            parts.push(format!("ENS {}", self.ens));
        }
        if !self.cis.is_empty() {
            parts.push(format!("CIS {}", self.cis));
        }
        parts.join(" · ")
    }
}

/// Text and category filter of the Rules screen (`/` starts text entry).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RuleFilter {
    pub text: String,
    pub category: Option<String>,
}

impl RuleFilter {
    pub fn matches(&self, row: &RuleRow) -> bool {
        if let Some(category) = &self.category {
            if &row.category != category {
                return false;
            }
        }
        if self.text.is_empty() {
            return true;
        }
        let needle = self.text.to_lowercase();
        row.id.to_lowercase().contains(&needle)
            || row.title.to_lowercase().contains(&needle)
            || row.description.to_lowercase().contains(&needle)
            || row.refs_line().to_lowercase().contains(&needle)
    }

    /// Completion for partial text typed into the filter line.
    pub fn push_text(&mut self, ch: char) {
        self.text.push(ch);
    }

    pub fn pop_text(&mut self) {
        self.text.pop();
    }
}

/// Rules screen state: all rows, the filter, the cursor and the selection
/// used by the Apply flow (space toggles).
#[derive(Debug, Clone, Default)]
pub struct RulesModel {
    pub rows: Vec<RuleRow>,
    pub filter: RuleFilter,
    pub cursor: usize,
    pub selected: HashSet<String>,
}

impl RulesModel {
    pub fn new(rows: Vec<RuleRow>) -> Self {
        Self {
            rows,
            filter: RuleFilter::default(),
            cursor: 0,
            selected: HashSet::new(),
        }
    }

    /// The rows passing the filter, in stable row order.
    pub fn visible(&self) -> Vec<&RuleRow> {
        self.rows
            .iter()
            .filter(|r| self.filter.matches(r))
            .collect()
    }

    pub fn move_cursor(&mut self, delta: i32) {
        let len = self.visible().len();
        if len == 0 {
            self.cursor = 0;
            return;
        }
        let cursor = self.cursor as i32 + delta;
        self.cursor = cursor.clamp(0, len as i32 - 1) as usize;
    }

    /// The row under the cursor (of the filtered view).
    pub fn focused(&self) -> Option<&RuleRow> {
        self.visible().get(self.cursor).copied()
    }

    pub fn toggle_selected(&mut self) {
        if let Some(row) = self.focused() {
            let id = row.id.clone();
            if self.selected.contains(&id) {
                self.selected.remove(&id);
            } else {
                self.selected.insert(id);
            }
        }
    }

    /// Selected rule ids in row order (stable apply order).
    pub fn selected_ids(&self) -> Vec<String> {
        self.rows
            .iter()
            .filter(|r| self.selected.contains(&r.id))
            .map(|r| r.id.clone())
            .collect()
    }

    /// Every category present in the rows, sorted.
    pub fn categories(&self) -> Vec<String> {
        let mut categories: Vec<String> = self
            .rows
            .iter()
            .map(|r| r.category.clone())
            .collect::<HashSet<_>>()
            .into_iter()
            .collect();
        categories.sort();
        categories
    }

    /// Cycle the category filter through `None, cat1, cat2, ..., None`.
    pub fn cycle_category(&mut self) {
        let categories = self.categories();
        let current = self.filter.category.clone();
        let next = match current {
            None => categories.first().cloned(),
            Some(cat) => {
                let index = categories.iter().position(|c| c == &cat);
                match index {
                    Some(i) if i + 1 < categories.len() => Some(categories[i + 1].clone()),
                    _ => None,
                }
            }
        };
        self.filter.category = next;
        self.cursor = 0;
    }

    /// Merge an audit result into the rows (last result per rule).
    pub fn apply_audit(&mut self, records: &[RuleRecord]) {
        for record in records {
            if let Some(row) = self.rows.iter_mut().find(|r| r.id == record.id) {
                row.status = Some(record.status);
                row.message = record.message.clone();
            }
        }
    }

    /// Counts of the last audit result over all rows.
    pub fn status_counts(&self) -> StatusCounts {
        let mut counts = StatusCounts::default();
        for row in &self.rows {
            match row.status {
                Some(RuleStatus::Pass) => counts.pass += 1,
                Some(RuleStatus::Fixed) => counts.fixed += 1,
                Some(RuleStatus::Failed) => counts.failed += 1,
                Some(RuleStatus::Skipped) => counts.skipped += 1,
                Some(RuleStatus::Error) => counts.error += 1,
                Some(RuleStatus::Planned) => counts.planned += 1,
                None => {}
            }
        }
        counts
    }
}

/// Overview screen model: host summary, last run, counts by result.
#[derive(Debug, Clone, Default)]
pub struct OverviewModel {
    pub host: Vec<(String, String)>,
    pub tool_present: usize,
    pub tool_total: usize,
    pub is_root: bool,
    pub counts: StatusCounts,
    pub audited: bool,
    pub last_run: Option<RunSummary>,
}

impl OverviewModel {
    pub fn from_doctor(items: &[crate::doctor::DoctorItem]) -> Self {
        let (host, tools): (
            Vec<&crate::doctor::DoctorItem>,
            Vec<&crate::doctor::DoctorItem>,
        ) = items.iter().partition(|i| !i.label.starts_with("Tool `"));
        Self {
            host: host
                .iter()
                .map(|i| (i.label.clone(), i.value.clone()))
                .collect(),
            tool_present: tools
                .iter()
                .filter(|i| i.value.starts_with("present"))
                .count(),
            tool_total: tools.len(),
            is_root: host
                .iter()
                .any(|i| i.label == "Running as root" && i.value == "yes"),
            counts: StatusCounts::default(),
            audited: false,
            last_run: None,
        }
    }
}

/// One row of the Runs screen.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunSummary {
    pub run_id: String,
    pub started_at: String,
    pub profile: String,
    pub dry_run: bool,
    pub rolled_back: bool,
    pub counts: StatusCounts,
    pub applied_rule_ids: Vec<String>,
}

impl RunSummary {
    pub fn from_record(record: &RunRecord) -> Self {
        Self {
            run_id: record.run_id.clone(),
            started_at: record.started_at.clone(),
            profile: record.profile.clone(),
            dry_run: record.dry_run,
            rolled_back: record.rolled_back,
            counts: adarga_core::count_statuses(&record.rules),
            applied_rule_ids: record
                .applied_rule_ids()
                .into_iter()
                .map(|s| s.to_string())
                .collect(),
        }
    }
}

/// Runs screen state.
#[derive(Debug, Clone, Default)]
pub struct RunsModel {
    pub runs: Vec<RunSummary>,
    pub cursor: usize,
}

impl RunsModel {
    pub fn move_cursor(&mut self, delta: i32) {
        let len = self.runs.len();
        if len == 0 {
            self.cursor = 0;
            return;
        }
        let cursor = self.cursor as i32 + delta;
        self.cursor = cursor.clamp(0, len as i32 - 1) as usize;
    }

    pub fn focused(&self) -> Option<&RunSummary> {
        self.runs.get(self.cursor)
    }
}

/// One progress entry of the Apply screen: the rule, its current phase
/// and its final status once known.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProgressEntry {
    pub rule_id: String,
    pub phase: Phase,
    pub done: Option<RuleStatus>,
}

/// Mirrors [adarga_core::Phase] without dragging engine types into the
/// render layer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    Plan,
    Act,
    Verify,
}

impl From<adarga_core::Phase> for Phase {
    fn from(phase: adarga_core::Phase) -> Self {
        match phase {
            adarga_core::Phase::Audit => Phase::Plan,
            adarga_core::Phase::Act => Phase::Act,
            adarga_core::Phase::Verify => Phase::Verify,
        }
    }
}

impl Phase {
    pub fn label(self) -> &'static str {
        match self {
            Phase::Plan => "plan",
            Phase::Act => "act",
            Phase::Verify => "verify",
        }
    }
}

/// Live progress of an engine run (apply or audit).
#[derive(Debug, Clone, Default)]
pub struct ProgressModel {
    pub entries: Vec<ProgressEntry>,
    pub total: usize,
}

impl ProgressModel {
    pub fn new(total: usize) -> Self {
        Self {
            entries: Vec::new(),
            total,
        }
    }

    pub fn observe(&mut self, event: &adarga_core::ProgressEvent) {
        match event {
            adarga_core::ProgressEvent::PhaseStart { rule_id, phase, .. } => {
                let phase = Phase::from(*phase);
                match self.entries.iter_mut().find(|e| &e.rule_id == rule_id) {
                    Some(entry) => entry.phase = phase,
                    None => self.entries.push(ProgressEntry {
                        rule_id: rule_id.clone(),
                        phase,
                        done: None,
                    }),
                }
            }
            adarga_core::ProgressEvent::RuleDone { rule_id, status } => {
                match self.entries.iter_mut().find(|e| &e.rule_id == rule_id) {
                    Some(entry) => entry.done = Some(*status),
                    None => self.entries.push(ProgressEntry {
                        rule_id: rule_id.clone(),
                        phase: Phase::Verify,
                        done: Some(*status),
                    }),
                }
            }
        }
    }

    /// Completed rules over the run total, for the progress gauge.
    pub fn completed(&self) -> usize {
        self.entries.iter().filter(|e| e.done.is_some()).count()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(id: &str, title: &str) -> RuleRow {
        RuleRow {
            id: id.to_string(),
            title: title.to_string(),
            category: id.split('.').next().unwrap_or("other").to_string(),
            severity: "high".to_string(),
            ens: String::new(),
            cis: String::new(),
            ccn_stic: String::new(),
            description: String::new(),
            has_remediation: true,
            status: None,
            message: String::new(),
        }
    }

    fn rules_model() -> RulesModel {
        RulesModel::new(vec![
            row("ssh.hardening", "SSH daemon hardening"),
            row("ssh.other", "Other SSH rule"),
            row("firewall.ufw", "Perimeter firewall"),
            row("banner.legal", "Legal banner"),
        ])
    }

    #[test]
    fn filter_matches_id_title_and_refs_case_insensitively() {
        let mut model = rules_model();
        model.filter.text = "SSH".to_string();
        assert_eq!(model.visible().len(), 2);

        model.filter.text = "firewall".to_string();
        assert_eq!(model.visible().len(), 1);
        assert_eq!(model.visible()[0].id, "firewall.ufw");

        model.filter.text = String::new();
        assert_eq!(model.visible().len(), 4);
    }

    #[test]
    fn category_filter_combines_with_text_filter() {
        let mut model = rules_model();
        model.filter.category = Some("ssh".to_string());
        assert_eq!(model.visible().len(), 2);
        model.filter.text = "other".to_string();
        assert_eq!(model.visible().len(), 1);
        assert_eq!(model.visible()[0].id, "ssh.other");
    }

    #[test]
    fn cursor_moves_and_clamps() {
        let mut model = rules_model();
        model.move_cursor(1);
        assert_eq!(model.cursor, 1);
        model.move_cursor(10);
        assert_eq!(model.cursor, 3);
        model.move_cursor(-10);
        assert_eq!(model.cursor, 0);
        // Cursor survives filtering to a shorter list.
        model.filter.text = "firewall".to_string();
        model.move_cursor(1);
        assert_eq!(model.cursor, 0);
        assert_eq!(model.focused().unwrap().id, "firewall.ufw");
    }

    #[test]
    fn selection_toggles_and_keeps_row_order() {
        let mut model = rules_model();
        model.cursor = 3;
        model.toggle_selected();
        model.cursor = 0;
        model.toggle_selected();
        assert_eq!(model.selected_ids(), vec!["ssh.hardening", "banner.legal"]);
        model.toggle_selected();
        assert_eq!(model.selected_ids(), vec!["banner.legal"]);
    }

    #[test]
    fn category_cycle_wraps_through_none() {
        let mut model = rules_model();
        assert_eq!(model.filter.category, None);
        model.cycle_category();
        assert_eq!(model.filter.category.as_deref(), Some("banner"));
        model.cycle_category();
        assert_eq!(model.filter.category.as_deref(), Some("firewall"));
        model.cycle_category();
        model.cycle_category();
        assert_eq!(model.filter.category, None, "cycle must wrap to None");
    }

    #[test]
    fn audit_merge_updates_status_and_counts() {
        let mut model = rules_model();
        assert_eq!(model.status_counts().pass, 0);
        let record = |id: &str, status: RuleStatus| RuleRecord {
            id: id.to_string(),
            title: String::new(),
            severity: String::new(),
            refs: adarga_core::Refs::default(),
            status,
            message: "msg".to_string(),
            checks: Vec::new(),
            post_checks: Vec::new(),
            files: Vec::new(),
            services: Vec::new(),
            commands: Vec::new(),
            warnings: Vec::new(),
            rollback_supported: true,
        };
        model.apply_audit(&[
            record("ssh.hardening", RuleStatus::Pass),
            record("firewall.ufw", RuleStatus::Failed),
        ]);
        let counts = model.status_counts();
        assert_eq!(counts.pass, 1);
        assert_eq!(counts.failed, 1);
        assert_eq!(
            model
                .rows
                .iter()
                .find(|r| r.id == "firewall.ufw")
                .unwrap()
                .message,
            "msg"
        );
    }

    #[test]
    fn progress_model_tracks_phases_and_completion() {
        let mut model = ProgressModel::new(2);
        model.observe(&adarga_core::ProgressEvent::PhaseStart {
            rule_id: "a.b".to_string(),
            index: 0,
            total: 2,
            phase: adarga_core::Phase::Act,
        });
        model.observe(&adarga_core::ProgressEvent::RuleDone {
            rule_id: "a.b".to_string(),
            status: RuleStatus::Fixed,
        });
        model.observe(&adarga_core::ProgressEvent::PhaseStart {
            rule_id: "c.d".to_string(),
            index: 1,
            total: 2,
            phase: adarga_core::Phase::Verify,
        });
        assert_eq!(model.completed(), 1);
        assert_eq!(model.entries.len(), 2);
        assert_eq!(model.entries[0].done, Some(RuleStatus::Fixed));
        assert_eq!(model.entries[1].phase, Phase::Verify);
        assert_eq!(model.entries[1].phase.label(), "verify");
    }

    #[test]
    fn overview_counts_doctor_items() {
        use crate::doctor::DoctorItem;
        let items = vec![
            DoctorItem {
                label: "Running as root".to_string(),
                value: "yes".to_string(),
            },
            DoctorItem {
                label: "Tool `ufw`".to_string(),
                value: "present (firewall)".to_string(),
            },
            DoctorItem {
                label: "Tool `visudo`".to_string(),
                value: "absent (sudo)".to_string(),
            },
        ];
        let model = OverviewModel::from_doctor(&items);
        assert!(model.is_root);
        assert_eq!(model.tool_present, 1);
        assert_eq!(model.tool_total, 2);
        assert_eq!(model.host.len(), 1);
    }
}
