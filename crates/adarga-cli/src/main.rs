// SPDX-License-Identifier: Apache-2.0
//! adarga: idempotent, standards-referenced Linux server hardening CLI.

use std::io::IsTerminal;
use std::path::{Path, PathBuf};
use std::time::Duration;

use adarga_core::{
    latest_run_dir, load_config_table, render_run_with, rollback, run_dir, selected_rule_ids,
    Profile, ResolvedProfile, Rule, RuleStatus, TextReportOptions,
};
use anyhow::{anyhow, Context, Result};
use clap::{CommandFactory, Parser, Subcommand};
use clap_complete::{generate, Shell};
use include_dir::{include_dir, Dir};

mod doctor;
mod ssh_flow;
mod tui;
mod ui;
mod update;

/// Rules embedded at build time (adding a rule needs no Rust change).
static EMBEDDED_RULES: Dir = include_dir!("$CARGO_MANIFEST_DIR/rules");
/// Profiles embedded at build time (`base`, `container-host`).
static EMBEDDED_PROFILES: Dir = include_dir!("$CARGO_MANIFEST_DIR/profiles");

const DEFAULT_STATE_ROOT: &str = "/var/lib/adarga";
const DEFAULT_CONFIG_PATH: &str = "/etc/adarga/config.toml";

/// Exit codes: `audit` and `verify` exit 0 when every check passes, 1 when
/// any rule fails, 2 on internal errors. `apply` exits 0 when the selected
/// rules were remediated and verified, 1 when any applied rule failed, 2 on
/// internal errors.
const EXIT_OK: i32 = 0;
const EXIT_CHECK_FAILED: i32 = 1;
const EXIT_INTERNAL: i32 = 2;

#[derive(Parser)]
#[command(
    name = "adarga",
    version,
    about = "Idempotent Linux server hardening CLI (ENS / CCN-STIC / CIS)",
    after_help = "Use `adarga audit` first; `adarga apply` is a dry run unless confirmed."
)]
struct Cli {
    /// State root for run journals and locks.
    #[arg(long, global = true, default_value = DEFAULT_STATE_ROOT)]
    state_root: String,
    /// Show the full error chain (for debugging).
    #[arg(long, global = true)]
    verbose: bool,
    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Subcommand)]
enum Commands {
    /// Pre-flight read-only report of the host.
    Doctor {
        /// Output format: text or json.
        #[arg(long, default_value = "text")]
        format: String,
    },
    /// Run read-only audit checks for a profile; never changes anything.
    Audit {
        /// Profile to audit.
        #[arg(long, default_value = "base")]
        profile: String,
        /// Output format: text or json.
        #[arg(long, default_value = "text")]
        format: String,
        /// Audit only these rule ids (repeatable).
        #[arg(long)]
        only: Vec<String>,
        /// Path to the host configuration TOML.
        #[arg(long)]
        config: Option<PathBuf>,
        /// Load rules and profiles from this directory instead of the
        /// embedded set.
        #[arg(long)]
        rules_dir: Option<PathBuf>,
    },
    /// Plan remediation, confirm a checkbox selection, then apply.
    ///
    /// Without --dry-run the command first audits the profile, shows the
    /// non-compliant rules as an interactive checklist and applies only the
    /// confirmed selection. Non-interactive terminals require --only or
    /// --yes. Applying ssh.hardening also requires the ssh access pre-flight:
    /// interactive runs guide choosing a non-root sudo account, a public key
    /// and the key-only SSH test; non-interactive runs fail safely without
    /// --ssh-access-user and --ssh-access-confirmed.
    Apply {
        /// Profile to apply.
        #[arg(long, default_value = "base")]
        profile: String,
        /// Print the plan without changing anything (skips selection).
        #[arg(long)]
        dry_run: bool,
        /// Apply every non-compliant rule without the interactive checklist.
        #[arg(long)]
        yes: bool,
        /// Apply only these rule ids (repeatable).
        #[arg(long)]
        only: Vec<String>,
        /// Fail instead of showing the interactive checklist on a TTY.
        #[arg(long)]
        non_interactive: bool,
        /// Non-root account with sudo whose key-only SSH access was
        /// verified before sshd is hardened. Required with
        /// --ssh-access-confirmed for non-interactive ssh.hardening apply.
        #[arg(long)]
        ssh_access_user: Option<String>,
        /// Explicitly confirms that a NEW key-only, non-multiplexed SSH
        /// session plus sudo was verified for --ssh-access-user. This is a
        /// human confirmation: adarga cannot verify a remote login itself.
        #[arg(long)]
        ssh_access_confirmed: bool,
        /// Path to the host configuration TOML.
        #[arg(long)]
        config: Option<PathBuf>,
        /// Load rules and profiles from this directory instead of the
        /// embedded set.
        #[arg(long)]
        rules_dir: Option<PathBuf>,
    },
    /// Re-check the rules that previous runs applied.
    Verify {
        /// Profile to verify.
        #[arg(long, default_value = "base")]
        profile: String,
        /// Verify only these rule ids (repeatable) instead of every rule
        /// applied by previous runs.
        #[arg(long)]
        only: Vec<String>,
        /// Output format: text or json.
        #[arg(long, default_value = "text")]
        format: String,
        /// Path to the host configuration TOML.
        #[arg(long)]
        config: Option<PathBuf>,
        /// Load rules and profiles from this directory instead of the
        /// embedded set.
        #[arg(long)]
        rules_dir: Option<PathBuf>,
    },
    /// Restore the file backups and service state of a run.
    Rollback {
        /// Run id to roll back (defaults to the latest run).
        #[arg(long)]
        run: Option<String>,
    },
    /// Render the report of a run (evidence for audits).
    ///
    /// The report only reads the stored run manifest under
    /// <state-root>/runs/<id>/; it never runs commands or inspects the
    /// host.
    ///
    /// Formats: text (compact human report that fits 80 columns, no
    /// colour), json (machine-readable evidence, unchanged shape) and
    /// html (self-contained report separating initial state, changes,
    /// final verification and warnings, each with its phase label).
    ///
    /// When neither --format nor --out is given, an interactive terminal
    /// gets the text report and redirected output or a pipe keeps the
    /// historical html default. With --out and no --format the format is
    /// inferred from the file extension (.html, .txt/.text, .json); any
    /// other extension keeps the html default. Text output honours
    /// NO_COLOR and carries standard references and detailed diagnostics
    /// only with --verbose (the html report always includes them). No
    /// PDF output is produced.
    Report {
        /// Run id to report (defaults to the latest run).
        #[arg(long)]
        run: Option<String>,
        /// Output format: text, json or html. Default: text on an
        /// interactive terminal, html when redirected or piped, and
        /// inferred from the --out extension when --format is omitted.
        #[arg(long)]
        format: Option<String>,
        /// Write the report to this path instead of stdout. Without
        /// --format, .html/.txt/.json select the format; other
        /// extensions keep the html default.
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Update the adarga binary from the GitHub releases.
    ///
    /// Checks the latest published release of AtajoLab/adarga-cli,
    /// downloads the binary for this platform, verifies it against the
    /// release SHA256SUMS and replaces the running executable
    /// atomically, keeping the previous one as `adarga.prev`. Needs
    /// network access; every call has a 10 second timeout.
    Update {
        /// Only report the latest version; never change anything.
        #[arg(long)]
        check: bool,
        /// Output format for --check: text or json.
        #[arg(long, default_value = "text")]
        format: String,
        /// Install this release tag (e.g. v0.2.0) instead of the
        /// latest; this may install an older version (a downgrade).
        #[arg(long)]
        version: Option<String>,
        /// Swap the current binary with the previously saved
        /// adarga.prev; running --undo twice toggles back and forth.
        #[arg(long, conflicts_with_all = ["check", "version"])]
        undo: bool,
    },
    /// Inspect the embedded rules and profiles.
    Rules {
        #[command(subcommand)]
        subcommand: RulesCommands,
    },
    /// Open the full-screen panel (same as running `adarga` alone).
    Tui,
    /// Generate shell completion for the given shell.
    Completion { shell: Shell },
}

#[derive(Subcommand)]
enum RulesCommands {
    /// List every embedded rule with its standard references.
    List,
    /// Show one rule in full.
    Show { id: String },
}

/// Resolved workspace content: rules, profiles and host config.
struct Workspace {
    rules: Vec<Rule>,
    profiles: Vec<Profile>,
    config: toml::Table,
}

fn load_workspace(rules_dir: Option<&Path>, config_path: Option<&Path>) -> Result<Workspace> {
    let rules = match rules_dir {
        Some(dir) => load_rules_from_disk(dir)?,
        None => load_embedded_rules()?,
    };
    let profiles = match rules_dir {
        Some(dir) => load_profiles_from_disk(dir)?,
        None => load_embedded_profiles()?,
    };
    let config = match config_path {
        Some(path) => path.to_string_lossy().into_owned(),
        None => DEFAULT_CONFIG_PATH.to_string(),
    };
    let config = load_config_table(&adarga_core::RealSystem::new(), &config)
        .context("loading host configuration")?;
    Ok(Workspace {
        rules,
        profiles,
        config,
    })
}

fn parse_rules_from_sources(sources: Vec<(String, String)>, kind: &str) -> Result<Vec<Rule>> {
    let mut rules = Vec::new();
    for (name, content) in sources {
        let rule =
            Rule::from_toml_str(&content).with_context(|| format!("parsing {kind} `{name}`"))?;
        if rules.iter().any(|r: &Rule| r.id == rule.id) {
            return Err(anyhow!("duplicate rule id `{}` in {kind}", rule.id));
        }
        rules.push(rule);
    }
    rules.sort_by(|a, b| a.id.cmp(&b.id));
    Ok(rules)
}

fn load_embedded_rules() -> Result<Vec<Rule>> {
    let mut sources = Vec::new();
    for file in EMBEDDED_RULES.files() {
        let name = file.path().to_string_lossy().to_string();
        let content = file
            .contents_utf8()
            .ok_or_else(|| anyhow!("rule file `{name}` is not valid UTF-8"))?;
        sources.push((name, content.to_string()));
    }
    parse_rules_from_sources(sources, "embedded rule")
}

fn load_rules_from_disk(dir: &Path) -> Result<Vec<Rule>> {
    let mut sources = Vec::new();
    let mut entries: Vec<PathBuf> = std::fs::read_dir(dir)
        .with_context(|| format!("reading rules directory {}", dir.display()))?
        .filter_map(|entry| entry.ok().map(|e| e.path()))
        .filter(|path| path.extension().is_some_and(|ext| ext == "toml"))
        .collect();
    entries.sort();
    for path in entries {
        let content = std::fs::read_to_string(&path)
            .with_context(|| format!("reading {}", path.display()))?;
        sources.push((path.display().to_string(), content));
    }
    parse_rules_from_sources(sources, "rule file")
}

fn load_profiles_from_sources(sources: Vec<(String, String)>) -> Result<Vec<Profile>> {
    let mut profiles = Vec::new();
    for (name, content) in sources {
        let profile = Profile::from_toml_str(&content)
            .with_context(|| format!("parsing profile `{name}`"))?;
        if profiles.iter().any(|p: &Profile| p.name == profile.name) {
            return Err(anyhow!("duplicate profile `{}`", profile.name));
        }
        profiles.push(profile);
    }
    profiles.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(profiles)
}

fn load_embedded_profiles() -> Result<Vec<Profile>> {
    let mut sources = Vec::new();
    for file in EMBEDDED_PROFILES.files() {
        let name = file.path().to_string_lossy().to_string();
        let content = file
            .contents_utf8()
            .ok_or_else(|| anyhow!("profile file `{name}` is not valid UTF-8"))?;
        sources.push((name, content.to_string()));
    }
    load_profiles_from_sources(sources)
}

/// Profiles live in `<rules_dir>/profiles/*.toml` on disk.
fn load_profiles_from_disk(rules_dir: &Path) -> Result<Vec<Profile>> {
    let profiles_dir = rules_dir.join("profiles");
    let mut sources = Vec::new();
    let mut entries: Vec<PathBuf> = std::fs::read_dir(&profiles_dir)
        .with_context(|| format!("reading profiles directory {}", profiles_dir.display()))?
        .filter_map(|entry| entry.ok().map(|e| e.path()))
        .filter(|path| path.extension().is_some_and(|ext| ext == "toml"))
        .collect();
    entries.sort();
    for path in entries {
        let content = std::fs::read_to_string(&path)
            .with_context(|| format!("reading {}", path.display()))?;
        sources.push((path.display().to_string(), content));
    }
    load_profiles_from_sources(sources)
}

fn resolve_profile(workspace: &Workspace, name: &str) -> Result<ResolvedProfile> {
    ResolvedProfile::resolve(&workspace.profiles, name).map_err(|e| anyhow!("{e}"))
}

/// One checklist line for the interactive selection: sorted by rule
/// category (the id prefix) so related rules cluster, with severity and
/// ENS reference shown (S8).
fn checklist_items(records: &[&adarga_core::RuleRecord], palette: &ui::Palette) -> Vec<String> {
    let mut sorted: Vec<&adarga_core::RuleRecord> = records.to_vec();
    let category =
        |r: &adarga_core::RuleRecord| r.id.split('.').next().unwrap_or("other").to_string();
    sorted.sort_by(|a, b| category(a).cmp(&category(b)).then_with(|| a.id.cmp(&b.id)));
    sorted
        .into_iter()
        .map(|record| {
            let mut meta = vec![palette.severity(&record.severity)];
            if !record.refs.ens.is_empty() {
                meta.push(format!("ENS {}", record.refs.ens));
            }
            format!(
                "{} — {} [{}]",
                ui::sanitize(&record.id),
                ui::sanitize(&record.title),
                ui::sanitize(&meta.join(" · "))
            )
        })
        .collect()
}

/// Run an audit with a friendly gerund progress line when the output is a
/// TTY ("Checking ssh.hardening"); silent when piped (S5, S20).
fn audit_with_progress_bar(
    system: &adarga_core::RealSystem,
    rules: &[Rule],
    profile: &ResolvedProfile,
    config: &toml::Table,
    only: Option<&[String]>,
) -> Result<adarga_core::AuditOutcome> {
    let bar = audit_bar();
    let progress = |event: adarga_core::ProgressEvent| {
        if let adarga_core::ProgressEvent::PhaseStart { rule_id, .. } = &event {
            bar.set_message(format!("Checking {rule_id}"));
        }
        if let adarga_core::ProgressEvent::RuleDone { .. } = &event {
            bar.inc(1);
        }
    };
    let outcome =
        adarga_core::audit_with_progress(system, rules, profile, config, only, Some(&progress))?;
    // Finding 11: finish_and_clear erases the spinner line completely on
    // a TTY. On a non-TTY stdout nothing may ever write escape sequences
    // (the hidden bar draws nothing; the explicit clear must follow the
    // same rule), so the clear runs only when the bar was visible.
    // The clear decision is pure so tests can pin the no-ANSI-on-pipe
    // rule: nothing is written when stdout is not a TTY.
    if clear_progress_line(std::io::stdout().is_terminal()) {
        bar.finish_and_clear();
        eprint!("\r\x1b[2K\r");
    }
    Ok(outcome)
}

/// Whether the spinner's erase-line sequence may be written: only on a
/// TTY stdout. On a pipe nothing may emit ANSI or cursor control
/// sequences, not even for clearing a progress line.
fn clear_progress_line(is_tty: bool) -> bool {
    is_tty
}

/// A quiet-until-ticked progress bar for audits.
fn audit_bar() -> indicatif::ProgressBar {
    if std::io::stdout().is_terminal() {
        let bar = indicatif::ProgressBar::new_spinner();
        bar.set_style(
            indicatif::ProgressStyle::default_spinner()
                .template("{spinner} {msg}")
                .expect("valid template"),
        );
        // Finding 11: draw nothing until the first tick actually
        // happens; a fast audit (common) finishes before any frame is
        // painted and leaves no fragments on screen.
        bar.enable_steady_tick(Duration::from_millis(500));
        bar
    } else {
        indicatif::ProgressBar::hidden()
    }
}

fn print_audit_outcome(
    outcome: &adarga_core::AuditOutcome,
    format: &str,
    _only: &[String],
    _title: &str,
) -> Result<()> {
    match format {
        "json" => {
            let json = serde_json::to_string_pretty(outcome)
                .map_err(|e| anyhow!("serialization failed: {e}"))?;
            println!("{json}");
        }
        "text" => {
            let ctx = ui::RenderContext::detect();
            print!("{}", ui::records::audit_text(&outcome.records, &ctx));
        }
        other => return Err(anyhow!("unknown format `{other}` (expected text or json)")),
    }
    Ok(())
}

/// Diagnostic messages of non-passing records, rendered under the table.
fn detail_lines(records: &[adarga_core::RuleRecord], ctx: &ui::RenderContext) -> String {
    use adarga_core::RuleStatus;
    let p = &ctx.palette;
    let mut out = String::new();
    for record in records {
        if matches!(record.status, RuleStatus::Pass | RuleStatus::Fixed) {
            continue;
        }
        let mut lines: Vec<String> = Vec::new();
        lines.extend(
            record
                .message
                .lines()
                .map(|l| ui::sanitize(l).trim().to_string())
                .filter(|l| !l.is_empty()),
        );
        lines.extend(record.warnings.iter().map(|w| format!("warning: {w}")));
        if lines.is_empty() {
            continue;
        }
        out.push_str(&format!(
            "  {} [{}]\n",
            p.dim(ui::sanitize(&record.id)),
            p.status(record.status)
        ));
        for line in lines {
            out.push_str(&format!("    {line}\n"));
        }
    }
    out.trim_end().to_string()
}

/// Select the rules to apply for the checklist flow. Returns the rule ids
/// or `None` when the flow printed its guidance instead (non-interactive
/// terminal without --only/--yes).
fn select_rules_to_apply(
    outcome: &adarga_core::AuditOutcome,
    only: &[String],
    yes: bool,
    non_interactive: bool,
) -> Result<Option<Vec<String>>> {
    let non_compliant = outcome.non_compliant();
    if !only.is_empty() {
        // Explicit --only selection wins over any interactive path.
        return Ok(Some(only.to_vec()));
    }
    if yes {
        return Ok(Some(non_compliant.iter().map(|r| r.id.clone()).collect()));
    }
    if non_interactive || !std::io::stdin().is_terminal() {
        // Degrade cleanly: list the non-compliant rules and tell the user
        // how to proceed without a TTY.
        eprintln!("No TTY available for the rule checklist. Nothing was applied.");
        eprintln!("Non-compliant rules:");
        for record in &non_compliant {
            eprintln!(
                "  {} — {}",
                ui::sanitize(&record.id),
                ui::sanitize(&record.title)
            );
        }
        eprintln!(
            "Pass `--only <rule-id>` (repeatable) to apply specific rules, or `--yes` to apply every non-compliant rule."
        );
        return Ok(None);
    }
    let items = checklist_items(&non_compliant, &ui::Palette::detect());
    let selection = dialoguer::MultiSelect::new()
        .with_prompt(format!(
            "Select the rules to harden ({} non-compliant) — space: toggle · enter: confirm · ctrl+c: cancel",
            non_compliant.len()
        ))
        .items(&items)
        .report(false)
        .interact()
        .map_err(|e| anyhow!("interactive selection failed: {e}"))?;
    if selection.is_empty() {
        println!("Nothing selected. Nothing was applied.");
        return Ok(None);
    }
    let ids = selected_rule_ids(&outcome.records, &selection).map_err(|e| anyhow!("{e}"))?;
    println!("Selected {} rule(s):", ids.len());
    for id in &ids {
        let record = non_compliant
            .iter()
            .find(|r| r.id == *id)
            .expect("selected id comes from the checklist");
        println!(
            "  {} — {}",
            ui::sanitize(&record.id),
            ui::sanitize(&record.title)
        );
    }
    let confirm = dialoguer::Confirm::new()
        .with_prompt(format!(
            "Apply {} rule(s)? The dry run (`--dry-run`) shows the plan without changes.",
            ids.len()
        ))
        .default(false)
        .interact()
        .map_err(|e| anyhow!("confirmation failed: {e}"))?;
    if !confirm {
        println!("Cancelled. Nothing was applied.");
        return Ok(None);
    }
    Ok(Some(ids))
}

fn resolve_run_dir(state_root: &str, requested: Option<&str>) -> Result<String> {
    match requested {
        Some(run_id) => Ok(run_dir(state_root, run_id)),
        None => latest_run_dir(&adarga_core::RealSystem::new(), state_root)
            .ok_or_else(|| anyhow!("no runs recorded under {state_root}")),
    }
}

/// Decide the report format: an explicit `--format` always wins;
/// otherwise `--out` infers .html/.txt/.json by extension (anything else
/// keeps the historical html default); otherwise an interactive terminal
/// gets the human text report while redirects and pipes keep the
/// historical html default.
fn resolve_report_format(
    explicit: Option<&str>,
    out: Option<&Path>,
    stdout_is_tty: bool,
) -> String {
    if let Some(format) = explicit {
        return format.to_string();
    }
    if let Some(path) = out {
        let extension = path
            .extension()
            .and_then(|ext| ext.to_str())
            .map(|ext| ext.to_ascii_lowercase());
        return match extension.as_deref() {
            Some("html") | Some("htm") => "html".to_string(),
            Some("txt") | Some("text") => "text".to_string(),
            Some("json") => "json".to_string(),
            _ => "html".to_string(),
        };
    }
    if stdout_is_tty {
        "text".to_string()
    } else {
        "html".to_string()
    }
}

fn main() {
    // Reset SIGPIPE to its default disposition so pipes like
    // `adarga report | head` terminate quietly instead of panicking on a
    // broken pipe.
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_DFL);
    }
    let cli = Cli::parse();
    let code = match run(&cli) {
        Ok(code) => code,
        Err(error) => {
            print_error(&error, cli.verbose);
            EXIT_INTERNAL
        }
    };
    std::process::exit(code);
}

/// Consistent error output (S10, S20): one clear coloured sentence on
/// stderr, the root cause in one line when the chain is deeper, and a
/// hint; the full chain only with `--verbose`.
fn print_error(error: &anyhow::Error, verbose: bool) {
    let palette = ui::Palette::detect();
    if verbose {
        eprintln!("{}", palette.bad(format!("error: {error:?}")));
        return;
    }
    eprintln!("{}", palette.bad(format!("error: {error}")));
    // The root cause, when the chain is deeper than the headline.
    let root = error
        .chain()
        .last()
        .map(|c| c.to_string())
        .filter(|root| *root != error.to_string());
    if let Some(root) = root {
        eprintln!("{}", palette.dim(format!("cause: {root}")));
    }
    match error_hint(error) {
        Some(hint) => eprintln!("{}", palette.accent(format!("hint: {hint}"))),
        None => eprintln!(
            "{}",
            palette.dim("hint: re-run with --verbose for the full error chain")
        ),
    }
}

/// Actionable hints for the errors users actually hit.
fn error_hint(error: &anyhow::Error) -> Option<String> {
    if let Some(adarga_core::EngineError::NotRoot) = error.downcast_ref() {
        return Some(
            "apply needs root; re-run with `sudo adarga apply ...`, or use `adarga audit` for a read-only check"
                .to_string(),
        );
    }
    let message = error.to_string();
    if message.starts_with("no runs recorded") {
        return Some("run `adarga apply` first; it records the run journal".to_string());
    }
    if message.starts_with("unknown rule") {
        return Some("list every rule with `adarga rules list`".to_string());
    }
    if message.starts_with("unknown format") || message.starts_with("unknown report format") {
        return Some(
            "supported formats: text, json (audit/doctor/verify), text, json, html (report)"
                .to_string(),
        );
    }
    if message.starts_with("unknown profile") {
        return Some("supported profiles: base, container-host".to_string());
    }
    if message.starts_with("parsing profile") || message.starts_with("loading host configuration") {
        return Some("check the TOML syntax of your --config / --rules-dir files".to_string());
    }
    None
}

fn run(cli: &Cli) -> Result<i32> {
    let command = match &cli.command {
        Some(command) => command,
        None => {
            // `adarga` with no arguments opens the panel (S3); without a
            // TTY print the normal help and exit 0 (finding 4).
            if std::io::stdin().is_terminal() && std::io::stdout().is_terminal() {
                let (app, profile) = load_tui_context(None, None, &cli.state_root)?;
                tui::run(app, profile).map_err(anyhow::Error::msg)?;
                return Ok(EXIT_OK);
            }
            let mut cmd = Cli::command();
            cmd.print_help()
                .context("printing help after no-tty fallback")?;
            return Ok(EXIT_OK);
        }
    };
    match command {
        Commands::Doctor { format } => {
            let system = adarga_core::RealSystem::new();
            let items = doctor::collect(&system);
            doctor::print_report(&items, format).map_err(anyhow::Error::msg)?;
            // New-version notice: cached (24h), bounded (3s), never
            // fails this command. Plain line; the critical commands never
            // run this check.
            let config = load_config_table(&system, DEFAULT_CONFIG_PATH)
                .context("loading host configuration")?;
            if let Some(line) =
                update::check_cached(&PathBuf::from(&cli.state_root), &config).line()
            {
                if format == "json" {
                    eprintln!("{line}");
                } else {
                    println!("{line}");
                }
            }
            Ok(EXIT_OK)
        }
        Commands::Audit {
            profile,
            format,
            only,
            config,
            rules_dir,
        } => {
            let workspace = load_workspace(rules_dir.as_deref(), config.as_deref())?;
            let resolved = resolve_profile(&workspace, profile)?;
            let system = adarga_core::RealSystem::new();
            let only_opt = (!only.is_empty()).then(|| only.clone());
            let outcome = audit_with_progress_bar(
                &system,
                &workspace.rules,
                &resolved,
                &workspace.config,
                only_opt.as_deref(),
            )?;
            print_audit_outcome(&outcome, format, only, profile)?;
            Ok(if outcome.all_passed() {
                EXIT_OK
            } else {
                EXIT_CHECK_FAILED
            })
        }
        Commands::Apply {
            profile,
            dry_run,
            yes,
            only,
            non_interactive,
            ssh_access_user,
            ssh_access_confirmed,
            config,
            rules_dir,
        } => {
            let workspace = load_workspace(rules_dir.as_deref(), config.as_deref())?;
            let resolved = resolve_profile(&workspace, profile)?;
            let system = adarga_core::RealSystem::new();

            // Always audit first: the checklist and the plan are built from
            // the audit, never applied blindly.
            let audit_outcome = audit_with_progress_bar(
                &system,
                &workspace.rules,
                &resolved,
                &workspace.config,
                (!only.is_empty()).then(|| only.clone()).as_deref(),
            )?;
            print_audit_outcome(
                &audit_outcome,
                "text",
                only,
                &format!("adarga audit — profile `{profile}`"),
            )?;
            let non_compliant = audit_outcome.non_compliant();
            if non_compliant.is_empty() {
                println!("All rules are compliant. Nothing to apply.");
                return Ok(EXIT_OK);
            }

            if *dry_run {
                // Dry-run skips the selection step and prints the plan only.
                // It stays read-only: no pre-flight prompts, no guard.
                let options = adarga_core::ApplyOptions {
                    profile_name: profile.clone(),
                    dry_run: true,
                    only: (!only.is_empty()).then(|| only.clone()),
                    state_root: cli.state_root.clone(),
                    ssh_access: None,
                };
                let outcome = adarga_core::apply(
                    &system,
                    &workspace.rules,
                    &resolved,
                    &workspace.config,
                    &options,
                )?;
                let ctx = ui::RenderContext::detect();
                let planned: Vec<adarga_core::RuleRecord> = outcome
                    .records
                    .iter()
                    .filter(|r| r.status == RuleStatus::Planned)
                    .cloned()
                    .collect();
                println!();
                println!(
                    "{}",
                    ctx.palette.heading("Dry-run plan (nothing was changed):")
                );
                println!("{}", ui::records::record_table(&planned, &ctx));
                let details = detail_lines(&planned, &ctx);
                if !details.is_empty() {
                    println!();
                    println!("{details}");
                }
                println!();
                let counts = adarga_core::count_statuses(&outcome.records);
                println!("{}", ui::records::status_summary_line(&counts, &ctx));
                return Ok(EXIT_OK);
            }

            let Some(mut ids) =
                select_rules_to_apply(&audit_outcome, only, *yes, *non_interactive)?
            else {
                return Ok(EXIT_OK);
            };

            // ssh access pre-flight: no file is written and sshd is not
            // reloaded until a non-root sudo account with a usable public
            // key is confirmed by the operator from another terminal.
            let mut ssh_access: Option<adarga_core::SshAccessConfirmation> = None;
            if let Some(rule) = workspace.rules.iter().find(|rule| {
                ids.contains(&rule.id) && rule.preflight == Some(adarga_core::Preflight::SshAccess)
            }) {
                let params = adarga_core::resolve_params(
                    &rule.params,
                    resolved.rule_params.get(&rule.id),
                    &workspace.config,
                );
                if *ssh_access_confirmed || ssh_access_user.is_some() {
                    // Explicit flags: the engine still verifies the local
                    // requirements and fails closed when they are missing.
                    ssh_access = Some(adarga_core::SshAccessConfirmation {
                        account: ssh_access_user.clone(),
                        verified: *ssh_access_confirmed,
                    });
                } else if !*non_interactive
                    && std::io::stdin().is_terminal()
                    && std::io::stdout().is_terminal()
                {
                    let mut prompter = ssh_flow::DialoguerPrompter;
                    match adarga_core::ssh_access::run_interactive_flow(
                        &system,
                        &params,
                        &mut prompter,
                    )
                    .map_err(|e| anyhow!("ssh access pre-flight failed: {e}"))?
                    {
                        adarga_core::PreflightOutcome::Approved(confirmation) => {
                            ssh_access = Some(confirmation);
                        }
                        adarga_core::PreflightOutcome::SkipRule => {
                            ids.retain(|id| id != &rule.id);
                            println!(
                                "Skipping `{}` for now; applying the remaining rules.",
                                rule.id
                            );
                            if ids.is_empty() {
                                println!("Nothing else selected. Nothing was applied.");
                                return Ok(EXIT_OK);
                            }
                        }
                        adarga_core::PreflightOutcome::Cancelled => {
                            println!("Cancelled. Nothing was applied.");
                            return Ok(EXIT_OK);
                        }
                    }
                } else {
                    eprintln!(
                        "`{}` needs explicit verification of key-only SSH access: pass --ssh-access-user <account> --ssh-access-confirmed after testing from another terminal.",
                        rule.id
                    );
                }
            }
            let options = adarga_core::ApplyOptions {
                profile_name: profile.clone(),
                dry_run: false,
                only: Some(ids),
                state_root: cli.state_root.clone(),
                ssh_access,
            };
            // Per-rule progress (rule name, plan / act / verify phases)
            // while the engine runs — only on a TTY.
            let bar = if std::io::stdout().is_terminal() {
                let bar = indicatif::ProgressBar::new(non_compliant.len() as u64);
                bar.set_style(
                    indicatif::ProgressStyle::default_bar()
                        .template("[{elapsed}] {bar:30} {pos}/{len} {msg}")
                        .expect("valid template"),
                );
                bar
            } else {
                indicatif::ProgressBar::hidden()
            };
            let progress = |event: adarga_core::ProgressEvent| {
                use adarga_core::{Phase, ProgressEvent};
                match &event {
                    ProgressEvent::PhaseStart {
                        rule_id,
                        phase,
                        index,
                        total,
                    } => {
                        bar.set_length(*total as u64);
                        let phase_label = match phase {
                            Phase::Audit => "planning",
                            Phase::Act => "applying",
                            Phase::Verify => "verifying",
                        };
                        bar.set_message(format!("{rule_id} ({phase_label})"));
                        let _ = index;
                    }
                    ProgressEvent::RuleDone { .. } => bar.inc(1),
                }
            };
            let outcome = adarga_core::apply_with_progress(
                &system,
                &workspace.rules,
                &resolved,
                &workspace.config,
                &options,
                Some(&progress),
            )?;
            bar.finish_and_clear();
            let ctx = ui::RenderContext::detect();
            println!();
            println!("{}", ui::records::record_table(&outcome.records, &ctx));
            println!();
            let counts = adarga_core::count_statuses(&outcome.records);
            println!("{}", ui::records::status_summary_line(&counts, &ctx));
            // The result table shows failing checks, not the rule message; the
            // ssh_access pre-flight reason must stay visible to the operator.
            for record in &outcome.records {
                if let Some(reason) = record
                    .message
                    .strip_prefix("ssh access pre-flight failed: ")
                {
                    println!("\n{} pre-flight: {reason}", record.id);
                }
            }
            if let Some(run_id) = &outcome.run_id {
                println!("Run journal: {}/runs/{run_id}", cli.state_root);
                println!("Evidence: adarga report --run {run_id}");
                println!("Undo: adarga rollback --run {run_id}");
            }
            Ok(if outcome.any_failed() {
                EXIT_CHECK_FAILED
            } else {
                EXIT_OK
            })
        }
        Commands::Verify {
            profile,
            only,
            format,
            config,
            rules_dir,
        } => {
            let workspace = load_workspace(rules_dir.as_deref(), config.as_deref())?;
            let resolved = resolve_profile(&workspace, profile)?;
            let system = adarga_core::RealSystem::new();
            let applied = applied_rule_ids(&system, &cli.state_root)?;
            let mut only = only.clone();
            if only.is_empty() {
                only = applied.iter().map(|s| s.to_string()).collect();
            }
            if only.is_empty() {
                println!("No previous apply runs recorded; nothing to verify.");
                return Ok(EXIT_OK);
            }
            let outcome = audit_with_progress_bar(
                &system,
                &workspace.rules,
                &resolved,
                &workspace.config,
                Some(&only),
            )?;
            print_audit_outcome(
                &outcome,
                format,
                &[],
                &format!("adarga verify — profile `{profile}` (rules applied by previous runs)"),
            )?;
            Ok(if outcome.all_passed() {
                EXIT_OK
            } else {
                EXIT_CHECK_FAILED
            })
        }
        Commands::Rollback { run } => {
            let system = adarga_core::RealSystem::new();
            let dir = resolve_run_dir(&cli.state_root, run.as_deref())?;
            let record = adarga_core::load_manifest(&system, &dir)
                .map_err(|e| anyhow!("loading run manifest: {e}"))?;
            if record.rolled_back {
                println!(
                    "Run {} was already rolled back; nothing to do.\nUse `adarga apply` to re-harden, or pass --run <id> for another run.",
                    record.run_id
                );
                return Ok(EXIT_OK);
            }
            println!(
                "Rolling back run {} (profile `{}`)",
                record.run_id, record.profile
            );
            let results =
                rollback(&system, &record).map_err(|e| anyhow!("rollback failed: {e}"))?;
            let ctx = ui::RenderContext::detect();
            println!("{}", ui::views::rollback_results(&results, &ctx));
            adarga_core::mark_rolled_back(&system, &dir, &record)
                .map_err(|e| anyhow!("marking run rolled back: {e}"))?;
            println!(
                "Run {} marked as rolled back (idempotence marker).",
                record.run_id
            );
            Ok(EXIT_OK)
        }
        Commands::Report { run, format, out } => {
            let system = adarga_core::RealSystem::new();
            let dir = resolve_run_dir(&cli.state_root, run.as_deref())?;
            let record = adarga_core::load_manifest(&system, &dir)
                .map_err(|e| anyhow!("loading run manifest: {e}"))?;
            let stdout_is_tty = std::io::stdout().is_terminal();
            let resolved = resolve_report_format(format.as_deref(), out.as_deref(), stdout_is_tty);
            let rendered = render_run_with(
                &record,
                &resolved,
                TextReportOptions {
                    verbose: cli.verbose,
                },
            )
            .map_err(|e| anyhow!("{e}"))?;
            match out {
                Some(path) => {
                    std::fs::write(path, rendered)
                        .with_context(|| format!("writing report to {}", path.display()))?;
                    println!("Report written to {}", path.display());
                }
                None if resolved == "text" => print!("{rendered}"),
                None => println!("{rendered}"),
            }
            Ok(EXIT_OK)
        }
        Commands::Update {
            check,
            format,
            version,
            undo,
        } => Ok(update::run_command(update::UpdateOptions {
            check: *check,
            format: format.clone(),
            version: version.clone(),
            undo: *undo,
        })),
        Commands::Rules { subcommand } => {
            let workspace = load_workspace(None, None)?;
            match subcommand {
                RulesCommands::List => {
                    let profiles: Vec<&str> =
                        workspace.profiles.iter().map(|p| p.name.as_str()).collect();
                    let ctx = ui::RenderContext::detect();
                    print!(
                        "{}",
                        ui::views::rules_list(&workspace.rules, &profiles, &ctx)
                    );
                }
                RulesCommands::Show { id } => {
                    let rule = workspace
                        .rules
                        .iter()
                        .find(|r| r.id == *id)
                        .ok_or_else(|| anyhow!("unknown rule `{id}` (see `adarga rules list`)"))?;
                    let ctx = ui::RenderContext::detect();
                    print!("{}", ui::views::rules_show(rule, &ctx));
                }
            }
            Ok(EXIT_OK)
        }
        Commands::Completion { shell } => {
            generate(
                *shell,
                &mut Cli::command(),
                "adarga",
                &mut std::io::stdout(),
            );
            Ok(EXIT_OK)
        }
        Commands::Tui => {
            let (app, profile) = load_tui_context(None, None, &cli.state_root)?;
            tui::run(app, profile).map_err(anyhow::Error::msg)?;
            Ok(EXIT_OK)
        }
    }
}

/// Load the workspace and build the panel's engine context. The global
/// `--state-root` is passed through so journals and rollback use the
/// same root as the plain commands (finding 3).
fn load_tui_context(
    rules_dir: Option<&Path>,
    config: Option<&Path>,
    state_root: &str,
) -> Result<(tui::EngineContext, String)> {
    let workspace = load_workspace(rules_dir, config)?;
    let resolved = resolve_profile(&workspace, "base")?;
    let profile = resolved.name.clone();
    let ctx = tui::EngineContext::new(
        workspace.rules,
        resolved,
        workspace.config,
        state_root.to_string(),
    );
    Ok((ctx, profile))
}

/// Rule ids applied (fixed or failed) by the latest runs, newest first,
/// from the run journals.
fn applied_rule_ids(system: &adarga_core::RealSystem, state_root: &str) -> Result<Vec<String>> {
    let mut ids = Vec::new();
    for run in adarga_core::list_runs(system, state_root).into_iter().rev() {
        let dir = run_dir(state_root, &run);
        let Ok(record) = adarga_core::load_manifest(system, &dir) else {
            continue;
        };
        for id in record.applied_rule_ids() {
            if !ids.iter().any(|existing| existing == id) {
                ids.push(id.to_string());
            }
        }
    }
    Ok(ids)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_config() -> toml::Table {
        toml::from_str(
            r#"
[banner]
text = "Authorized uses only."
[firewall]
allowed_ports = [22, 80, 443]
trusted_interface = ""
[ssh]
allow_users = []
[sysctl]
ip_forward_off = true
[modules]
"#,
        )
        .unwrap()
    }

    /// Planned-change presentation must never leak a literal template or
    /// a partial command: every rule is described in human language with
    /// real values or an explicit pending condition.
    #[test]
    fn planned_changes_never_leak_templates() {
        let rules = load_embedded_rules().expect("embedded rules parse");
        let config = sample_config();
        for rule in &rules {
            let params = adarga_core::resolve_params(&rule.params, None, &config);
            let row = crate::tui::model::RuleRow::from_rule(rule, None, String::new(), &params);
            for change in &row.planned_changes {
                assert!(!change.contains("{{"), "rule {}: {change}", rule.id);
                assert!(!change.contains("}}"), "rule {}: {change}", rule.id);
            }
            if rule.id == "firewall.ufw" {
                let joined = row.planned_changes.join("\n");
                assert!(
                    !joined.contains("allow in on"),
                    "no partial command for a missing value: {joined}"
                );
                assert!(
                    joined.contains("port 22") && joined.contains("port 443"),
                    "real ports must be shown: {joined}"
                );
                assert!(
                    joined.contains("skipped until firewall.trusted_interface is set"),
                    "missing condition value must be stated: {joined}"
                );
            }
        }
    }

    /// Every embedded rule must parse, have a unique id, and its file
    /// templates and command arguments must render against the default
    /// parameters plus a sample host config.
    #[test]
    fn embedded_rules_parse_and_render() {
        let rules = load_embedded_rules().expect("embedded rules parse");
        assert_eq!(rules.len(), 16, "expected the 16 reference rules");
        for rule in &rules {
            assert_eq!(rule.schema, adarga_core::RULE_SCHEMA_VERSION);
            let config = sample_config();
            let params = adarga_core::resolve_params(&rule.params, None, &config);
            if let Some(apply) = &rule.apply {
                for action in &apply.actions {
                    match action {
                        adarga_core::Action::WriteFile {
                            content,
                            path,
                            owner,
                            group,
                            ..
                        } => {
                            adarga_core::render(content, &params)
                                .unwrap_or_else(|e| panic!("rule {} content: {e}", rule.id));
                            adarga_core::render(path, &params)
                                .unwrap_or_else(|e| panic!("rule {} path: {e}", rule.id));
                            adarga_core::render(owner, &params).unwrap();
                            adarga_core::render(group, &params).unwrap();
                        }
                        adarga_core::Action::Command { argv, .. } => {
                            for element in argv {
                                adarga_core::render(element, &params)
                                    .unwrap_or_else(|e| panic!("rule {} argv: {e}", rule.id));
                            }
                        }
                        _ => {}
                    }
                    if let Some(when) = action.when() {
                        adarga_core::render_when(when, &params)
                            .unwrap_or_else(|e| panic!("rule {} when: {e}", rule.id));
                    }
                }
            }
            if let Some(verify) = &rule.verify {
                let _ = verify;
            }
            for check in rule.audit.checks.iter().chain(
                rule.verify
                    .as_ref()
                    .map(|v| v.checks.as_slice())
                    .unwrap_or(&[]),
            ) {
                match check {
                    adarga_core::Check::FileContains { path, all, any } => {
                        adarga_core::render(path, &params).unwrap();
                        for pattern in all.iter().chain(any.iter()) {
                            adarga_core::render(pattern, &params)
                                .unwrap_or_else(|e| panic!("rule {} pattern: {e}", rule.id));
                        }
                    }
                    adarga_core::Check::Command { argv, expect } => {
                        for element in argv {
                            adarga_core::render(element, &params)
                                .unwrap_or_else(|e| panic!("rule {} argv: {e}", rule.id));
                        }
                        if let adarga_core::CommandExpect::OutputContains { patterns } = expect {
                            for pattern in patterns {
                                adarga_core::render(pattern, &params)
                                    .unwrap_or_else(|e| panic!("rule {} expect: {e}", rule.id));
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
    }

    #[test]
    fn ssh_hardening_uses_the_ssh_access_preflight_only() {
        let rules = load_embedded_rules().unwrap();
        let ssh_rule = rules
            .iter()
            .find(|rule| rule.id == "ssh.hardening")
            .expect("ssh.hardening rule present");
        assert_eq!(ssh_rule.preflight, Some(adarga_core::Preflight::SshAccess));
        for rule in &rules {
            if rule.id != "ssh.hardening" {
                assert_eq!(rule.preflight, None, "rule {} must not opt in", rule.id);
            }
        }
    }

    #[test]
    fn embedded_rules_have_expected_ids() {
        let rules = load_embedded_rules().unwrap();
        let ids: Vec<&str> = rules.iter().map(|r| r.id.as_str()).collect();
        for expected in [
            "updates.unattended_security",
            "firewall.ufw",
            "ssh.hardening",
            "banner.legal",
            "kernel.disable_unused_modules",
            "sysctl.hardening",
            "limits.core_dumps",
            "permissions.identity_files",
            "auditd.watch_rules",
            "fail2ban.jails",
            "clamav.daemon",
            "timesync.timesyncd",
            "services.disable_unused",
            "sudo.policy",
            "apparmor.enable",
            "swap.audit",
        ] {
            assert!(ids.contains(&expected), "missing rule {expected}");
        }
    }

    #[test]
    fn embedded_rules_reference_known_ens_codes() {
        // ENS codes must come from the verified RD 311/2022 list only.
        const KNOWN: &[&str] = &[
            "op.acc.1",
            "op.acc.2",
            "op.acc.3",
            "op.acc.4",
            "op.acc.5",
            "op.acc.6",
            "op.exp.1",
            "op.exp.2",
            "op.exp.3",
            "op.exp.4",
            "op.exp.5",
            "op.exp.6",
            "op.exp.7",
            "op.exp.8",
            "op.exp.9",
            "op.exp.10",
            "op.ext.4",
            "op.mon.1",
            "op.mon.2",
            "op.mon.3",
            "mp.com.1",
            "mp.com.2",
            "mp.com.3",
            "mp.com.4",
            "mp.si.2",
            "mp.si.3",
            "mp.info.6",
        ];
        for rule in load_embedded_rules().unwrap() {
            if !rule.refs.ens.is_empty() {
                assert!(
                    KNOWN.contains(&rule.refs.ens.as_str()),
                    "rule {} uses unknown ENS code `{}`",
                    rule.id,
                    rule.refs.ens
                );
            }
            // CCN-STIC stays empty until the owner supplies the PDFs.
            assert!(
                rule.refs.ccn_stic.is_empty()
                    || rule.refs.ccn_stic.starts_with("CCN-STIC 610-25 Anexo"),
                "rule {} has a non-conforming CCN-STIC reference `{}`",
                rule.id,
                rule.refs.ccn_stic
            );
            // NOT-FOUND rules stay empty.
            const NOT_FOUND: &[&str] = &[
                "banner.legal",
                "fail2ban.jails",
                "timesync.timesyncd",
                "apparmor.enable",
                "swap.audit",
            ];
            if NOT_FOUND.contains(&rule.id.as_str()) {
                assert!(
                    rule.refs.ccn_stic.is_empty(),
                    "rule {} was reported NOT FOUND but has a CCN-STIC reference",
                    rule.id
                );
            }
        }
    }

    #[test]
    fn embedded_rules_cis_ids_are_verified_or_empty() {
        // Identifiers taken only from ComplianceAsCode cis_ubuntu2404.
        const VERIFIED: &[&str] = &[
            "package_ufw_installed",
            "service_ufw_enabled",
            "set_ufw_default_rule",
            "check_ufw_active",
            "sshd_disable_root_login",
            "sshd_enable_warning_banner_net",
            "sshd_set_idle_timeout",
            "sshd_set_keepalive",
            "sshd_set_login_grace_time",
            "sshd_set_max_auth_tries",
            "sshd_set_max_sessions",
            "sshd_disable_empty_passwords",
            "sshd_do_not_permit_user_env",
            "sshd_limit_user_access",
            "sshd_disable_forwarding",
            "file_permissions_sshd_config",
            "banner_etc_issue_cis",
            "kernel_module_cramfs_disabled",
            "kernel_module_freevxfs_disabled",
            "kernel_module_hfs_disabled",
            "kernel_module_hfsplus_disabled",
            "kernel_module_jffs2_disabled",
            "kernel_module_squashfs_disabled",
            "kernel_module_udf_disabled",
            "kernel_module_usb-storage_disabled",
            "kernel_module_dccp_disabled",
            "kernel_module_sctp_disabled",
            "kernel_module_rds_disabled",
            "kernel_module_tipc_disabled",
            "sysctl_net_ipv4_ip_forward",
            "sysctl_net_ipv4_conf_all_send_redirects",
            "sysctl_net_ipv4_icmp_echo_ignore_broadcasts",
            "sysctl_net_ipv4_conf_all_accept_redirects",
            "sysctl_net_ipv4_conf_all_rp_filter",
            "sysctl_net_ipv4_conf_all_accept_source_route",
            "sysctl_net_ipv4_conf_all_log_martians",
            "sysctl_net_ipv4_tcp_syncookies",
            "sysctl_kernel_randomize_va_space",
            "sysctl_kernel_yama_ptrace_scope",
            "audit_rules_sysadmin_actions",
            "audit_rules_immutable",
            "package_apparmor_installed",
            "all_apparmor_profiles_in_enforce_complain_mode",
            "package_timesyncd_installed",
            "service_timesyncd_configured",
            "package_cups_removed",
            "service_cups_disabled",
            "package_avahi_removed",
            "service_avahi-daemon_disabled",
            "package_rpcbind_removed",
            "service_rpcbind_disabled",
            "sudo_add_use_pty",
            "sudo_custom_logfile",
            "disable_users_coredumps",
            "file_permissions_etc_shadow",
            "file_permissions_etc_gshadow",
            "file_permissions_etc_passwd",
            "file_permissions_etc_group",
        ];
        for rule in load_embedded_rules().unwrap() {
            if !rule.refs.cis.is_empty() {
                assert!(
                    VERIFIED.contains(&rule.refs.cis.as_str()),
                    "rule {} uses unverified CIS id `{}`",
                    rule.id,
                    rule.refs.cis
                );
            }
        }
    }

    #[test]
    fn ccn_stic_refs_follow_the_supplied_mapping() {
        // Mapping from the coordinator's Anexo C table (pending owner
        // verification against the official PDF).
        const EXPECTED: &[(&str, &str)] = &[
            (
                "updates.unattended_security",
                "CCN-STIC 610-25 Anexo C.3.2 Mantenimiento y actualizaciones de seguridad",
            ),
            (
                "firewall.ufw",
                "CCN-STIC 610-25 Anexo C.2.1 Implementación de medidas de seguridad",
            ),
            (
                "ssh.hardening",
                "CCN-STIC 610-25 Anexo C.3.1 Mecanismo de autenticación",
            ),
            (
                "kernel.disable_unused_modules",
                "CCN-STIC 610-25 Anexo C.2.1",
            ),
            ("sysctl.hardening", "CCN-STIC 610-25 Anexo C.2.1"),
            ("limits.core_dumps", "CCN-STIC 610-25 Anexo C.2.1"),
            ("permissions.identity_files", "CCN-STIC 610-25 Anexo C.2.1"),
            ("auditd.watch_rules", "CCN-STIC 610-25 Anexo C.2.1"),
            (
                "clamav.daemon",
                "CCN-STIC 610-25 Anexo C.3.3 Protección frente a código dañino",
            ),
            (
                "services.disable_unused",
                "CCN-STIC 610-25 Anexo C.2.4 Configuración de seguridad",
            ),
            (
                "sudo.policy",
                "CCN-STIC 610-25 Anexo C.2.3.1 Segregación de funciones y tareas",
            ),
        ];
        let rules = load_embedded_rules().unwrap();
        for (rule_id, expected_prefix) in EXPECTED {
            let rule = rules
                .iter()
                .find(|r| r.id == *rule_id)
                .unwrap_or_else(|| panic!("missing rule {rule_id}"));
            assert!(
                rule.refs.ccn_stic.starts_with(expected_prefix),
                "rule {rule_id} ccn_stic `{}` does not start with `{expected_prefix}`",
                rule.refs.ccn_stic
            );
        }
    }

    #[test]
    fn profiles_parse_and_container_host_extends_base() {
        let profiles = load_embedded_profiles().unwrap();
        assert!(profiles.iter().any(|p| p.name == "base"));
        let container = profiles
            .iter()
            .find(|p| p.name == "container-host")
            .expect("container-host profile exists");
        assert_eq!(container.extends.as_deref(), Some("base"));

        let resolved = ResolvedProfile::resolve(&profiles, "container-host").unwrap();
        // Container hosts keep ip_forward enabled and squashfs loaded.
        let sysctl = resolved
            .rule_params
            .get("sysctl.hardening")
            .and_then(|t| t.get("sysctl"))
            .and_then(|v| v.as_table())
            .unwrap();
        assert_eq!(
            sysctl.get("ip_forward_off").and_then(|v| v.as_bool()),
            Some(false)
        );
        let modules = resolved
            .rule_params
            .get("kernel.disable_unused_modules")
            .and_then(|t| t.get("modules"))
            .and_then(|v| v.as_table())
            .and_then(|t| t.get("list"))
            .and_then(|v| v.as_array())
            .unwrap();
        assert!(
            !modules.iter().any(|v| v.as_str() == Some("squashfs")),
            "container hosts must keep squashfs loaded"
        );
        // Base profile has no skips or overrides.
        let base = ResolvedProfile::resolve(&profiles, "base").unwrap();
        assert!(base.skip_rules.is_empty());
        assert!(base.rule_params.is_empty());
    }

    #[test]
    fn workspace_rejects_duplicate_rules() {
        let err = parse_rules_from_sources(
            vec![
                ("a.toml".to_string(), DUPLICATE.to_string()),
                ("b.toml".to_string(), DUPLICATE.to_string()),
            ],
            "test",
        )
        .unwrap_err();
        assert!(err.to_string().contains("duplicate rule id"), "{err}");
    }

    const DUPLICATE: &str = r#"
id = "dup.rule"
title = "t"
description = "d"
severity = "low"

[[audit.checks]]
type = "swap_report"
"#;

    #[test]
    fn checklist_items_group_by_category_and_show_meta() {
        let make = |id: &str, title: &str, severity: &str, ens: &str| adarga_core::RuleRecord {
            id: id.to_string(),
            title: title.to_string(),
            severity: severity.to_string(),
            refs: adarga_core::Refs {
                ens: ens.to_string(),
                cis: String::new(),
                ccn_stic: String::new(),
            },
            status: RuleStatus::Failed,
            message: String::new(),
            checks: Vec::new(),
            post_checks: Vec::new(),
            files: Vec::new(),
            services: Vec::new(),
            commands: Vec::new(),
            warnings: Vec::new(),
            rollback_supported: true,
        };
        let records = [
            make("ssh.hardening", "SSH hardening", "high", "op.acc.6"),
            make("banner.legal", "Legal banner", "low", ""),
            make("ssh.other", "SSH other", "medium", ""),
        ];
        let refs: Vec<&adarga_core::RuleRecord> = records.iter().collect();
        let items = checklist_items(&refs, &ui::Palette::plain());
        assert_eq!(items.len(), 3, "{items:?}");
        // Categories cluster: banner.* before ssh.*.
        assert!(
            items[0].starts_with("banner.legal — Legal banner [low]"),
            "{items:?}"
        );
        assert!(
            items[1].starts_with("ssh.hardening — SSH hardening [high · ENS op.acc.6]"),
            "{items:?}"
        );
        assert!(
            items[2].starts_with("ssh.other — SSH other [medium]"),
            "{items:?}"
        );
    }
    #[test]
    fn progress_clear_never_writes_to_a_non_tty() {
        // The erase-line clear is gated on a TTY: piped stdout must get
        // no ANSI or cursor control sequences at all.
        assert!(!clear_progress_line(false));
        assert!(clear_progress_line(true));
    }

    #[test]
    fn report_format_resolution_honours_explicit_tty_pipe_and_out_extension() {
        // Interactive terminal, no --format, no --out: compact human text.
        assert_eq!(resolve_report_format(None, None, true), "text");
        // Redirect or pipe: historical html default is kept.
        assert_eq!(resolve_report_format(None, None, false), "html");
        // Explicit --format always wins, whatever the TTY or extension.
        assert_eq!(resolve_report_format(Some("json"), None, true), "json");
        assert_eq!(
            resolve_report_format(Some("text"), Some(Path::new("/tmp/r.html")), false),
            "text"
        );
        // --out without --format infers from .html/.txt/.json.
        assert_eq!(
            resolve_report_format(None, Some(Path::new("/tmp/r.html")), true),
            "html"
        );
        assert_eq!(
            resolve_report_format(None, Some(Path::new("/tmp/r.txt")), false),
            "text"
        );
        assert_eq!(
            resolve_report_format(None, Some(Path::new("/tmp/r.text")), false),
            "text"
        );
        assert_eq!(
            resolve_report_format(None, Some(Path::new("/tmp/r.JSON")), true),
            "json"
        );
        // Any other extension keeps the previous html default.
        assert_eq!(
            resolve_report_format(None, Some(Path::new("/tmp/r.out")), true),
            "html"
        );
        assert_eq!(
            resolve_report_format(None, Some(Path::new("/tmp/noext")), true),
            "html"
        );
    }

    #[test]
    fn report_help_explains_formats_out_and_verbose() {
        let mut command = Cli::command();
        let report = command
            .find_subcommand_mut("report")
            .expect("report subcommand");
        let long = report.render_long_help().to_string();
        for expected in [
            "text",
            "json",
            "html",
            "--format",
            "--out",
            ".txt",
            ".json",
            "--verbose",
            "NO_COLOR",
            "PDF",
            "80 columns",
        ] {
            assert!(
                long.contains(expected),
                "report help missing `{expected}`:\n{long}"
            );
        }
    }

    /// The classic sudo validator must accept the full embedded policy
    /// content. Uses the real binary only when it exists on this host; the
    /// engine unit tests cover the engine paths hermetically.
    #[test]
    fn embedded_sudo_policy_is_accepted_by_classic_visudo_when_available() {
        let classic = Path::new("/usr/sbin/visudo.ws");
        if !classic.exists() {
            return;
        }
        let rules = load_embedded_rules().unwrap();
        let rule = rules
            .iter()
            .find(|r| r.id == "sudo.policy")
            .expect("sudo.policy embedded");
        let params = adarga_core::resolve_params(&rule.params, None, &sample_config());
        let apply = rule.apply.as_ref().unwrap();
        let content = apply
            .actions
            .iter()
            .find_map(|action| match action {
                adarga_core::Action::WriteFile { content, .. } => {
                    Some(adarga_core::render(content, &params).unwrap())
                }
                _ => None,
            })
            .expect("sudo.policy writes a file");
        let dir =
            std::env::temp_dir().join(format!("adarga-visudo-classic-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let candidate = dir.join("10-hardening");
        std::fs::write(&candidate, &content).unwrap();
        let output = std::process::Command::new(classic)
            .args(["-cf", candidate.to_str().unwrap()])
            .output()
            .unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        assert!(
            output.status.success(),
            "classic visudo rejected the full policy: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    #[test]
    fn error_hints_cover_the_common_failures() {
        let not_root = anyhow::Error::new(adarga_core::EngineError::NotRoot);
        assert!(error_hint(&not_root).unwrap().contains("sudo"));

        let no_runs = anyhow!("no runs recorded under /var/lib/adarga");
        assert!(error_hint(&no_runs).unwrap().contains("adarga apply"));

        let unknown_rule = anyhow!("unknown rule `nope` (see `adarga rules list`)");
        assert!(error_hint(&unknown_rule).unwrap().contains("rules list"));

        let other = anyhow!("something unexpected");
        assert!(error_hint(&other).is_none());
    }
}
