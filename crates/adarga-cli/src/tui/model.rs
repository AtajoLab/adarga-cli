// SPDX-License-Identifier: Apache-2.0
//! Pure view-models for the full-screen panel (S11-S13): everything the
//! screens render is computed here, in plain data, with no terminal or
//! ratatui types involved. Rendering only projects these models.

use std::collections::HashSet;

use adarga_core::{Action, Rule, RuleRecord, RuleStatus, RunRecord, StatusCounts};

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
    /// Human-readable summary of what `apply` would change, one line per
    /// action (paths and commands rendered against the resolved params).
    pub planned_changes: Vec<String>,
    /// Free-text note on what rollback restores, when the rule ships one.
    pub rollback_note: Option<String>,
    /// Whether applying this rule requires root.
    pub requires_root: bool,
    /// Whether the rule is safe to run inside a container.
    pub safe_in_container: bool,
    /// Whether the remediation can be undone by `adarga rollback`.
    pub rollback_supported: bool,
    /// Free-text platform note (e.g. supported Ubuntu releases).
    pub platform: Option<String>,
}

impl RuleRow {
    pub fn from_rule(
        rule: &Rule,
        status: Option<RuleStatus>,
        message: String,
        params: &toml::Table,
    ) -> Self {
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
            planned_changes: summarize_actions(rule, params),
            rollback_note: rule.rollback.clone(),
            requires_root: rule.requires_root,
            safe_in_container: rule.safe_in_container,
            rollback_supported: rule.rollback_supported,
            platform: rule.platform.clone(),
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

/// Dotted lookup in the resolved parameter table (mirrors the engine's
/// parameter addressing without changing it).
fn lookup_param<'a>(params: &'a toml::Table, dotted: &str) -> Option<&'a toml::Value> {
    let mut current = params;
    let mut segments = dotted.split('.').peekable();
    while let Some(segment) = segments.next() {
        let value = current.get(segment)?;
        if segments.peek().is_none() {
            return Some(value);
        }
        current = value.as_table()?;
    }
    None
}

/// Whether the parameter is missing or empty, so its value cannot be used.
fn param_is_unset(params: &toml::Table, dotted: &str) -> bool {
    match lookup_param(params, dotted) {
        None => true,
        Some(toml::Value::String(value)) => value.trim().is_empty(),
        Some(toml::Value::Array(values)) => values.is_empty(),
        _ => false,
    }
}

/// Extract parameter names referenced by a template (inside `{{ ... }}`).
/// Used only to describe missing data; rendering stays with the engine.
fn referenced_params(template: &str) -> Vec<String> {
    let mut names: Vec<String> = Vec::new();
    let mut rest = template;
    while let Some(start) = rest.find("{{") {
        let after = &rest[start + 2..];
        let Some(end) = after.find("}}") else {
            break;
        };
        let expr = &after[..end];
        for token in expr.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '.')) {
            let token = token.trim_matches('.');
            if token.is_empty() || token.chars().next().is_some_and(|c| c.is_ascii_digit()) {
                continue;
            }
            if matches!(
                token,
                "true" | "false" | "and" | "or" | "not" | "if" | "else"
            ) {
                continue;
            }
            if !names.iter().any(|name| name == token) {
                names.push(token.to_string());
            }
        }
        rest = &after[end + 2..];
    }
    names
}

fn contains_template(value: &str) -> bool {
    value.contains("{{")
}

/// Evaluate an action `when` guard with the resolved parameters, exactly as
/// the engine does. Presentation never assumes a conditional step runs.
enum ConditionState {
    Active,
    Skipped { expr: String },
    Unresolved { expr: String },
}

fn condition_state(action: &Action, params: &toml::Table) -> ConditionState {
    match action.when() {
        None => ConditionState::Active,
        Some(expr) => match adarga_core::render_when(expr, params) {
            Ok(true) => ConditionState::Active,
            Ok(false) => ConditionState::Skipped { expr: expr.clone() },
            Err(_) => ConditionState::Unresolved { expr: expr.clone() },
        },
    }
}

/// Human description of a conditional step whose guard is not met (or
/// cannot be evaluated yet): names the pending parameter in plain words and
/// never prints a partial command.
fn describe_condition(intent: &str, expr: &str, params: &toml::Table) -> String {
    let vars = referenced_params(expr);
    let pending: Vec<&String> = vars
        .iter()
        .filter(|name| param_is_unset(params, name))
        .collect();
    if let Some(var) = pending.first() {
        format!("{intent}: skipped until {var} is set (currently not set)")
    } else if !vars.is_empty() {
        let list = vars.join(", ");
        format!("{intent}: skipped because its condition is not met ({list})")
    } else {
        format!("{intent}: skipped because its condition is not met")
    }
}

fn missing_var(strings: &[&str], params: &toml::Table) -> Option<String> {
    for value in strings {
        for var in referenced_params(value) {
            if var == "item" {
                continue;
            }
            if lookup_param(params, &var).is_none() || param_is_unset(params, &var) {
                return Some(var);
            }
        }
    }
    None
}

/// Human description of a fully resolved command. Unknown commands keep
/// their exact argv; known UFW steps read as actions in plain language.
fn describe_resolved_command(argv: &[String]) -> String {
    match argv {
        [a, b, c, d] if a == "ufw" && b == "default" && c == "deny" && d == "incoming" => {
            "deny incoming traffic by default (ufw default deny incoming)".to_string()
        }
        [a, b, c, d] if a == "ufw" && b == "default" && c == "allow" && d == "outgoing" => {
            "allow outgoing traffic by default (ufw default allow outgoing)".to_string()
        }
        [a, b, c] if a == "ufw" && b == "--force" && c == "enable" => {
            "enable the firewall now and at boot (ufw --force enable)".to_string()
        }
        [a, b, target] if a == "ufw" && b == "allow" => describe_ufw_allow(target),
        [a, b, c, d, iface] if a == "ufw" && b == "allow" && c == "in" && d == "on" => {
            format!("allow inbound traffic on trusted interface {iface} (ufw allow in on {iface})")
        }
        _ => format!("run {}", argv.join(" ")),
    }
}

fn describe_ufw_allow(target: &str) -> String {
    match target.split_once('/') {
        Some((port, proto)) if proto == "tcp" || proto == "udp" => format!(
            "allow inbound {} traffic on port {} (ufw allow {})",
            proto.to_uppercase(),
            port,
            target
        ),
        _ => format!("allow inbound traffic to {target} (ufw allow {target})"),
    }
}

/// Intent of a raw command template, used when a value is missing so the
/// screen can say what the step is for without showing a partial command.
fn describe_command_intent(argv: &[String]) -> String {
    match argv {
        [a, b, c, d] if a == "ufw" && b == "default" && c == "deny" && d == "incoming" => {
            "deny incoming traffic by default".to_string()
        }
        [a, b, c, d] if a == "ufw" && b == "default" && c == "allow" && d == "outgoing" => {
            "allow outgoing traffic by default".to_string()
        }
        [a, b, c] if a == "ufw" && b == "--force" && c == "enable" => {
            "enable the firewall now and at boot".to_string()
        }
        [a, b, c, d, _] if a == "ufw" && b == "allow" && c == "in" && d == "on" => {
            "allow inbound traffic on the configured trusted interface".to_string()
        }
        [a, b, _] if a == "ufw" && b == "allow" => {
            "allow inbound traffic on a configured port".to_string()
        }
        _ => {
            let program = argv.first().map(String::as_str).unwrap_or("the command");
            format!("run the configured {program} command")
        }
    }
}

fn describe_command_each_intent(argv_template: &[String], list: &str) -> String {
    let is_ufw_port = argv_template.first().map(String::as_str) == Some("ufw")
        && argv_template.get(1).map(String::as_str) == Some("allow")
        && argv_template
            .last()
            .is_some_and(|part| part.contains("/tcp"));
    if is_ufw_port {
        format!("allow inbound TCP traffic on the ports configured in {list}")
    } else {
        format!("run one configured command per item in {list}")
    }
}

/// One or more human-readable lines per apply action, describing what
/// `adarga apply` would change. Values are shown only when the resolved
/// parameters provide them; conditions and missing data are stated in
/// plain language instead of printing literal templates or partial
/// commands. This is a static description of the rule's actions, not a
/// simulation of the engine.
fn summarize_actions(rule: &Rule, params: &toml::Table) -> Vec<String> {
    let Some(apply) = &rule.apply else {
        return Vec::new();
    };
    let mut lines = Vec::new();
    for action in &apply.actions {
        lines.extend(describe_action(action, params));
    }
    lines
}

fn describe_action(action: &Action, params: &toml::Table) -> Vec<String> {
    let render_path = |value: &str| -> String {
        match adarga_core::render(value, params) {
            Ok(rendered) if !rendered.trim().is_empty() => rendered,
            _ => {
                let vars = referenced_params(value);
                match vars.first() {
                    Some(var) => format!("configured file (pending: {var} is not set)"),
                    None => "configured file".to_string(),
                }
            }
        }
    };
    match action {
        Action::WriteFile { path, mode, .. } => {
            vec![format!("write {} (mode {mode})", render_path(path))]
        }
        Action::InstallPackages {
            names, optional, ..
        } => {
            let label = if *optional {
                "install packages (optional)"
            } else {
                "install packages"
            };
            vec![format!("{label}: {}", names.join(", "))]
        }
        Action::Command { argv, .. } => {
            let intent = describe_command_intent(argv);
            match condition_state(action, params) {
                ConditionState::Active => {
                    let argv_refs: Vec<&str> = argv.iter().map(String::as_str).collect();
                    if let Some(var) = missing_var(&argv_refs, params) {
                        return vec![format!(
                            "{intent}: pending configuration value {var} (not set)"
                        )];
                    }
                    let mut rendered = Vec::with_capacity(argv.len());
                    for part in argv {
                        match adarga_core::render(part, params) {
                            Ok(value) if !(value.is_empty() && contains_template(part)) => {
                                rendered.push(value)
                            }
                            _ => {
                                return vec![format!(
                                    "{intent}: pending configuration value (not set)"
                                )];
                            }
                        }
                    }
                    vec![describe_resolved_command(&rendered)]
                }
                ConditionState::Skipped { expr } | ConditionState::Unresolved { expr } => {
                    vec![describe_condition(&intent, &expr, params)]
                }
            }
        }
        Action::CommandEach {
            argv_template,
            list,
            ..
        } => {
            let intent = describe_command_each_intent(argv_template, list);
            match condition_state(action, params) {
                ConditionState::Active => match lookup_param(params, list) {
                    Some(toml::Value::Array(elements)) => {
                        if elements.is_empty() {
                            vec![format!("{intent}: nothing to do because {list} is empty")]
                        } else {
                            let mut lines = Vec::new();
                            for element in elements {
                                let mut item_params = params.clone();
                                match toml::Value::try_from(element.clone()) {
                                    Ok(value) => {
                                        item_params.insert("item".to_string(), value);
                                    }
                                    Err(_) => {
                                        lines.push(format!(
                                            "{intent}: one item could not be described"
                                        ));
                                        continue;
                                    }
                                }
                                let mut rendered = Vec::new();
                                let mut ok = true;
                                for part in argv_template {
                                    match adarga_core::render(part, &item_params) {
                                        Ok(value)
                                            if !(value.is_empty() && contains_template(part)) =>
                                        {
                                            rendered.push(value)
                                        }
                                        _ => {
                                            ok = false;
                                            break;
                                        }
                                    }
                                }
                                if ok {
                                    lines.push(describe_resolved_command(&rendered));
                                } else {
                                    lines.push(format!(
                                        "{intent}: an item is missing a required value"
                                    ));
                                }
                            }
                            lines
                        }
                    }
                    None | Some(_) => vec![format!(
                        "{intent}: pending configuration value {list} (not set)"
                    )],
                },
                ConditionState::Skipped { expr } | ConditionState::Unresolved { expr } => {
                    vec![describe_condition(&intent, &expr, params)]
                }
            }
        }
        Action::EnableService { name, .. } => vec![format!("enable service {name}")],
        Action::RestartService { name, .. } => vec![format!("restart service {name}")],
        Action::ReloadService { name, .. } => vec![format!("reload service {name}")],
        Action::DisableService {
            name, if_present, ..
        } => vec![format!(
            "disable service {name}{}",
            if *if_present { " (if present)" } else { "" }
        )],
        Action::FileMode { path, mode, .. } => {
            vec![format!("set mode {mode} on {}", render_path(path))]
        }
        Action::FileOwner {
            path, owner, group, ..
        } => vec![format!(
            "set owner {owner}:{group} on {}",
            render_path(path)
        )],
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

/// The audit headline shared by Home and Results: the coverage is the
/// primary signal, failures are prioritized, and a zero-checked audit
/// never reads as a success.
pub fn audit_headline(counts: &StatusCounts, total: usize) -> String {
    let checked = counts.pass + counts.fixed + counts.failed + counts.error;
    let issues = counts.failed + counts.error;
    if checked == 0 {
        "No rules checked".to_string()
    } else if issues > 0 {
        format!(
            "{issues} issue{} to review",
            if issues == 1 { "" } else { "s" }
        )
    } else if counts.skipped > 0 {
        format!("Partial audit · {checked} of {total} checked")
    } else {
        format!("All {total} rules pass")
    }
}

/// Home subtitle for the "View results" entry: the shared headline, plus
/// explicit partial coverage when failures are prioritized over skipped
/// rules, so the user sees both the problem and the coverage.
pub fn audit_home_subtitle(counts: &StatusCounts, total: usize) -> String {
    let headline = audit_headline(counts, total);
    let checked = counts.pass + counts.fixed + counts.failed + counts.error;
    let issues = counts.failed + counts.error;
    if issues > 0 && checked < total {
        format!("{headline} · {checked} of {total} checked")
    } else {
        headline
    }
}

/// Which subset the Results screen shows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ResultsFilter {
    /// Only the rules that need attention (fail + error).
    Issues,
    /// Every audited rule.
    #[default]
    All,
}

/// Results screen state: the audit outcome sorted so the most important
/// problems come first, with an Issues/All filter and a cursor.
#[derive(Debug, Clone, Default)]
pub struct ResultsModel {
    pub filter: ResultsFilter,
    pub cursor: usize,
}

/// Rank for sorting results: problems (fail/error) first by descending
/// severity, then the remaining states, then rules not yet audited.
fn result_rank(row: &RuleRow) -> u8 {
    match row.status {
        Some(RuleStatus::Failed | RuleStatus::Error) => 0,
        Some(RuleStatus::Skipped) => 1,
        Some(RuleStatus::Planned) => 2,
        Some(RuleStatus::Pass | RuleStatus::Fixed) => 3,
        None => 4,
    }
}

fn severity_order(severity: &str) -> u8 {
    match severity {
        "high" => 0,
        "medium" => 1,
        "low" => 2,
        _ => 3,
    }
}

impl ResultsModel {
    /// The audited rows in display order: problems first (descending
    /// severity), then the rest, stable by id within each group.
    pub fn sorted<'a>(&self, rows: &'a [RuleRow]) -> Vec<&'a RuleRow> {
        let mut ordered: Vec<&RuleRow> = rows.iter().filter(|r| r.status.is_some()).collect();
        ordered.sort_by(|a, b| {
            result_rank(a)
                .cmp(&result_rank(b))
                .then_with(|| severity_order(&a.severity).cmp(&severity_order(&b.severity)))
                .then_with(|| a.id.cmp(&b.id))
        });
        ordered
    }

    /// The rows passing the current Issues/All filter.
    pub fn visible<'a>(&self, rows: &'a [RuleRow]) -> Vec<&'a RuleRow> {
        self.sorted(rows)
            .into_iter()
            .filter(|r| match self.filter {
                ResultsFilter::Issues => {
                    matches!(r.status, Some(RuleStatus::Failed | RuleStatus::Error))
                }
                ResultsFilter::All => true,
            })
            .collect()
    }

    pub fn move_cursor(&mut self, delta: i32, len: usize) {
        if len == 0 {
            self.cursor = 0;
            return;
        }
        let cursor = self.cursor as i32 + delta;
        self.cursor = cursor.clamp(0, len as i32 - 1) as usize;
    }

    /// The row under the cursor (of the filtered view).
    pub fn focused<'a>(&self, rows: &'a [RuleRow]) -> Option<&'a RuleRow> {
        self.visible(rows).get(self.cursor).copied()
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

    fn counts(failed: usize, error: usize, pass: usize, skipped: usize) -> StatusCounts {
        StatusCounts {
            pass,
            fixed: 0,
            failed,
            skipped,
            error,
            planned: 0,
        }
    }

    #[test]
    fn audit_headline_covers_partial_no_check_and_issues() {
        // 1 pass + 15 skipped is a partial audit, never "no failures".
        assert_eq!(
            audit_headline(&counts(0, 0, 1, 15), 16),
            "Partial audit · 1 of 16 checked"
        );
        // Zero checked rules is explicit, never a success.
        assert_eq!(audit_headline(&counts(0, 0, 0, 16), 16), "No rules checked");
        // Failures are prioritized.
        assert_eq!(
            audit_headline(&counts(2, 0, 1, 0), 16),
            "2 issues to review"
        );
        // A clean full audit passes.
        assert_eq!(
            audit_headline(&counts(0, 0, 16, 0), 16),
            "All 16 rules pass"
        );
    }

    #[test]
    fn audit_home_subtitle_adds_partial_coverage_only_with_issues() {
        // Partial coverage with a failure: both the issue and the coverage.
        assert_eq!(
            audit_home_subtitle(&counts(1, 0, 0, 1), 2),
            "1 issue to review · 1 of 2 checked"
        );
        // No issues: the partial headline already carries the coverage.
        assert_eq!(
            audit_home_subtitle(&counts(0, 0, 1, 15), 16),
            "Partial audit · 1 of 16 checked"
        );
        // Zero checked: still explicit, never a success.
        assert_eq!(
            audit_home_subtitle(&counts(0, 0, 0, 16), 16),
            "No rules checked"
        );
    }

    fn firewall_params(ports: Vec<i64>, trusted: Option<&str>) -> toml::Table {
        let mut firewall = toml::Table::new();
        firewall.insert(
            "allowed_ports".to_string(),
            toml::Value::Array(ports.into_iter().map(toml::Value::Integer).collect()),
        );
        if let Some(iface) = trusted {
            firewall.insert(
                "trusted_interface".to_string(),
                toml::Value::String(iface.to_string()),
            );
        }
        let mut params = toml::Table::new();
        params.insert("firewall".to_string(), toml::Value::Table(firewall));
        params
    }

    fn firewall_actions() -> Vec<Action> {
        vec![
            Action::InstallPackages {
                names: vec!["ufw".to_string()],
                optional: false,
                when: None,
            },
            Action::Command {
                argv: vec![
                    "ufw".to_string(),
                    "default".to_string(),
                    "deny".to_string(),
                    "incoming".to_string(),
                ],
                failure: Default::default(),
                when: None,
                warning: None,
                unless_service_active: None,
                skipped_warning: None,
            },
            Action::CommandEach {
                argv_template: vec![
                    "ufw".to_string(),
                    "allow".to_string(),
                    "{{ item }}/tcp".to_string(),
                ],
                list: "firewall.allowed_ports".to_string(),
                failure: Default::default(),
                when: None,
            },
            Action::Command {
                argv: vec![
                    "ufw".to_string(),
                    "allow".to_string(),
                    "in".to_string(),
                    "on".to_string(),
                    "{{ firewall.trusted_interface }}".to_string(),
                ],
                failure: Default::default(),
                when: Some("{{ firewall.trusted_interface != '' }}".to_string()),
                warning: None,
                unless_service_active: None,
                skipped_warning: None,
            },
            Action::Command {
                argv: vec![
                    "ufw".to_string(),
                    "--force".to_string(),
                    "enable".to_string(),
                ],
                failure: Default::default(),
                when: None,
                warning: None,
                unless_service_active: None,
                skipped_warning: None,
            },
        ]
    }

    #[test]
    fn firewall_changes_show_real_ports_and_human_condition() {
        let params = firewall_params(vec![22, 80, 443], Some(""));
        let lines: Vec<String> = firewall_actions()
            .iter()
            .flat_map(|action| describe_action(action, &params))
            .collect();
        let joined = lines.join("\n");
        assert!(!joined.contains("{{"), "literal template leaked: {joined}");
        assert!(
            !joined.contains("allow in on"),
            "partial command leaked: {joined}"
        );
        assert!(joined.contains("port 22"), "{joined}");
        assert!(joined.contains("port 80"), "{joined}");
        assert!(joined.contains("port 443"), "{joined}");
        assert!(
            joined.contains("skipped until firewall.trusted_interface is set"),
            "condition and pending data must be human: {joined}"
        );
    }

    #[test]
    fn firewall_changes_use_known_truste_interface_value() {
        let params = firewall_params(vec![22], Some("eth1"));
        let lines: Vec<String> = firewall_actions()
            .iter()
            .flat_map(|action| describe_action(action, &params))
            .collect();
        let joined = lines.join("\n");
        assert!(
            joined.contains("trusted interface eth1 (ufw allow in on eth1)"),
            "{joined}"
        );
        assert!(!joined.contains("skipped until"), "{joined}");
    }

    #[test]
    fn firewall_changes_with_empty_ports_say_nothing_to_open() {
        let params = firewall_params(vec![], Some(""));
        let lines: Vec<String> = firewall_actions()
            .iter()
            .flat_map(|action| describe_action(action, &params))
            .collect();
        let joined = lines.join("\n");
        assert!(
            joined.contains("firewall.allowed_ports is empty"),
            "{joined}"
        );
        assert!(!joined.contains("{{"), "{joined}");
        assert!(!joined.contains("port 22"), "{joined}");
    }

    #[test]
    fn command_each_without_list_is_pending_not_partial() {
        let action = Action::CommandEach {
            argv_template: vec![
                "ufw".to_string(),
                "allow".to_string(),
                "{{ item }}/tcp".to_string(),
            ],
            list: "firewall.allowed_ports".to_string(),
            failure: Default::default(),
            when: None,
        };
        let lines = describe_action(&action, &toml::Table::new());
        let joined = lines.join("\n");
        assert!(
            joined.contains("pending configuration value firewall.allowed_ports (not set)"),
            "{joined}"
        );
        assert!(!joined.contains("{{"), "{joined}");
    }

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
            planned_changes: Vec::new(),
            rollback_note: None,
            requires_root: true,
            safe_in_container: true,
            rollback_supported: true,
            platform: None,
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
