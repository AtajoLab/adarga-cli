// SPDX-License-Identifier: Apache-2.0
//! adarga: idempotent, standards-referenced Linux server hardening CLI.

use std::io::IsTerminal;
use std::path::{Path, PathBuf};

use adarga_core::{
    apply, audit, latest_run_dir, load_config_table, render_run, rollback, run_dir,
    selected_rule_ids, Profile, ResolvedProfile, Rule, RuleStatus, RunRecord,
};
use anyhow::{anyhow, Context, Result};
use clap::{CommandFactory, Parser, Subcommand};
use clap_complete::{generate, Shell};
use include_dir::{include_dir, Dir};

mod doctor;
mod ssh_flow;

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
    #[command(subcommand)]
    command: Commands,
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
    Report {
        /// Run id to report (defaults to the latest run).
        #[arg(long)]
        run: Option<String>,
        /// Output format: html or json.
        #[arg(long, default_value = "html")]
        format: String,
        /// Write the report to this path instead of stdout.
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Inspect the embedded rules and profiles.
    Rules {
        #[command(subcommand)]
        subcommand: RulesCommands,
    },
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

/// One-line summary of a rule record for text output.
fn record_line(record: &adarga_core::RuleRecord) -> String {
    let mut refs = Vec::new();
    if !record.refs.ens.is_empty() {
        refs.push(format!("ENS {}", record.refs.ens));
    }
    if !record.refs.cis.is_empty() {
        refs.push(format!("CIS {}", record.refs.cis));
    }
    if !record.refs.ccn_stic.is_empty() {
        // Self-descriptive section string; no prefix.
        refs.push(record.refs.ccn_stic.clone());
    }
    let refs = if refs.is_empty() {
        String::new()
    } else {
        format!(" [{}]", refs.join(", "))
    };
    format!(
        "[{}] {} ({}){} {}",
        match record.status {
            RuleStatus::Pass => "PASS",
            RuleStatus::Fixed => "FIXED",
            RuleStatus::Failed => "FAIL",
            RuleStatus::Skipped => "SKIP",
            RuleStatus::Error => "ERROR",
            RuleStatus::Planned => "PLAN",
        },
        record.id,
        record.severity,
        refs,
        record.title
    )
}

fn print_audit_outcome(outcome: &adarga_core::AuditOutcome, format: &str) -> Result<()> {
    match format {
        "json" => {
            let json = serde_json::to_string_pretty(outcome)
                .map_err(|e| anyhow!("serialization failed: {e}"))?;
            println!("{json}");
        }
        "text" => {
            for record in &outcome.records {
                println!("{}", record_line(record));
                if !record.message.is_empty() {
                    for line in record.message.lines() {
                        println!("  {line}");
                    }
                }
                for warning in &record.warnings {
                    println!("  warning: {warning}");
                }
            }
            let counts = adarga_core::count_statuses(&outcome.records);
            println!(
                "summary: {} pass, {} fixed, {} failed, {} skipped, {} errors, {} planned (profile `{}`)",
                counts.pass, counts.fixed, counts.failed, counts.skipped, counts.error,
                counts.planned, outcome.profile
            );
        }
        other => return Err(anyhow!("unknown format `{other}` (expected text or json)")),
    }
    Ok(())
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
            eprintln!("  {}", record_line(record));
        }
        eprintln!(
            "Pass `--only <rule-id>` (repeatable) to apply specific rules, or `--yes` to apply every non-compliant rule."
        );
        return Ok(None);
    }
    let items: Vec<String> = non_compliant
        .iter()
        .map(|r| {
            let mut refs = String::new();
            if !r.refs.ens.is_empty() {
                refs.push_str(&format!(" · ENS {}", r.refs.ens));
            }
            if !r.refs.cis.is_empty() {
                refs.push_str(&format!(" · CIS {}", r.refs.cis));
            }
            format!(
                "{} — {} [{},{}]{}",
                r.id,
                r.title,
                r.severity,
                r.status_label_for_select(),
                refs
            )
        })
        .collect();
    let selection = dialoguer::MultiSelect::new()
        .with_prompt("Select the rules to harden (space to toggle, enter to confirm)")
        .items(&items)
        .interact()
        .map_err(|e| anyhow!("interactive selection failed: {e}"))?;
    if selection.is_empty() {
        println!("Nothing selected. Nothing was applied.");
        return Ok(None);
    }
    let ids = selected_rule_ids(&outcome.records, &selection).map_err(|e| anyhow!("{e}"))?;
    println!("Selected rules:");
    for id in &ids {
        println!("  {id}");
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

fn apply_outcome_to_run_record(outcome: &adarga_core::ApplyOutcome) -> RunRecord {
    RunRecord {
        run_id: outcome
            .run_id
            .clone()
            .unwrap_or_else(|| "dry-run".to_string()),
        started_at: "see manifest".to_string(),
        finished_at: String::new(),
        profile: outcome.profile.clone(),
        dry_run: outcome.dry_run,
        rolled_back: false,
        rules: outcome.records.clone(),
    }
}

fn resolve_run_dir(state_root: &str, requested: Option<&str>) -> Result<String> {
    match requested {
        Some(run_id) => Ok(run_dir(state_root, run_id)),
        None => latest_run_dir(&adarga_core::RealSystem::new(), state_root)
            .ok_or_else(|| anyhow!("no runs recorded under {state_root}")),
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
            eprintln!("error: {error:#}");
            EXIT_INTERNAL
        }
    };
    std::process::exit(code);
}

fn run(cli: &Cli) -> Result<i32> {
    match &cli.command {
        Commands::Doctor { format } => {
            let system = adarga_core::RealSystem::new();
            let items = doctor::collect(&system);
            doctor::print_report(&items, format).map_err(anyhow::Error::msg)?;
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
            let outcome = audit(
                &system,
                &workspace.rules,
                &resolved,
                &workspace.config,
                only_opt.as_deref(),
            )?;
            print_audit_outcome(&outcome, format)?;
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
            let audit_outcome = audit(
                &system,
                &workspace.rules,
                &resolved,
                &workspace.config,
                (!only.is_empty()).then(|| only.clone()).as_deref(),
            )?;
            print_audit_outcome(&audit_outcome, "text")?;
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
                let outcome = apply(
                    &system,
                    &workspace.rules,
                    &resolved,
                    &workspace.config,
                    &options,
                )?;
                println!();
                println!("Dry-run plan (nothing was changed):");
                for record in &outcome.records {
                    if record.status == RuleStatus::Planned {
                        println!("{}", record_line(record));
                        for line in record.message.lines() {
                            println!("  {line}");
                        }
                    }
                }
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
            let outcome = apply(
                &system,
                &workspace.rules,
                &resolved,
                &workspace.config,
                &options,
            )?;
            println!();
            println!(
                "{}",
                render_run(&apply_outcome_to_run_record(&outcome), "text")?
            );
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
            let outcome = audit(
                &system,
                &workspace.rules,
                &resolved,
                &workspace.config,
                Some(&only),
            )?;
            print_audit_outcome(&outcome, format)?;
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
            for (rule_id, outcome, notes) in &results {
                let label = match outcome {
                    adarga_core::RollbackOutcome::Reverted => "REVERTED",
                    adarga_core::RollbackOutcome::PartiallyReverted => "PARTIAL",
                    adarga_core::RollbackOutcome::NothingToDo => "NOTHING",
                };
                println!("[{label}] {rule_id}");
                for note in notes {
                    println!("  {note}");
                }
            }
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
            let rendered = render_run(&record, format).map_err(|e| anyhow!("{e}"))?;
            match out {
                Some(path) => {
                    std::fs::write(path, rendered)
                        .with_context(|| format!("writing report to {}", path.display()))?;
                    println!("Report written to {}", path.display());
                }
                None => println!("{rendered}"),
            }
            Ok(EXIT_OK)
        }
        Commands::Rules { subcommand } => {
            let workspace = load_workspace(None, None)?;
            match subcommand {
                RulesCommands::List => {
                    for rule in &workspace.rules {
                        let ens = if rule.refs.ens.is_empty() {
                            "-".to_string()
                        } else {
                            rule.refs.ens.clone()
                        };
                        let cis = if rule.refs.cis.is_empty() {
                            "-".to_string()
                        } else {
                            rule.refs.cis.clone()
                        };
                        println!(
                            "{:<28} {:<6} ENS {:<8} CIS {} — {}",
                            rule.id,
                            rule.severity.as_str(),
                            ens,
                            cis,
                            rule.title
                        );
                    }
                    println!(
                        "\n{} rules, profiles: base, container-host",
                        workspace.rules.len()
                    );
                }
                RulesCommands::Show { id } => {
                    let rule = workspace
                        .rules
                        .iter()
                        .find(|r| r.id == *id)
                        .ok_or_else(|| anyhow!("unknown rule `{id}` (see `adarga rules list`)"))?;
                    let json = serde_json::to_string_pretty(rule)
                        .map_err(|e| anyhow!("serialization failed: {e}"))?;
                    println!("{json}");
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
    }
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

/// Extra display helper used only by the checklist formatting.
trait StatusLabel {
    fn status_label_for_select(&self) -> &'static str;
}

impl StatusLabel for adarga_core::RuleRecord {
    fn status_label_for_select(&self) -> &'static str {
        match self.status {
            RuleStatus::Pass => "pass",
            RuleStatus::Fixed => "fixed",
            RuleStatus::Failed => "fail",
            RuleStatus::Skipped => "skip",
            RuleStatus::Error => "error",
            RuleStatus::Planned => "planned",
        }
    }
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
    fn selection_helpers_format_records() {
        let record = adarga_core::RuleRecord {
            id: "test.rule".to_string(),
            title: "Test rule".to_string(),
            severity: "high".to_string(),
            refs: adarga_core::Refs {
                ens: "op.exp.8".to_string(),
                cis: String::new(),
                ccn_stic: String::new(),
            },
            status: RuleStatus::Failed,
            message: "missing file".to_string(),
            checks: Vec::new(),
            post_checks: Vec::new(),
            files: Vec::new(),
            services: Vec::new(),
            commands: Vec::new(),
            warnings: vec!["one warning".to_string()],
            rollback_supported: true,
        };
        let line = record_line(&record);
        assert!(
            line.starts_with("[FAIL] test.rule (high) [ENS op.exp.8]"),
            "{line}"
        );
        assert!(line.contains("Test rule"));
    }
}
