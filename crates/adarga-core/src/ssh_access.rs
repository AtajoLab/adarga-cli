// SPDX-License-Identifier: Apache-2.0
//! Safe pre-flight flow for `ssh.hardening`.
//!
//! Disabling root login and password authentication can lock the operator out
//! of a remote host: after the session closes there is no way back in without
//! a console. Before the rule writes its sshd drop-in or reloads OpenSSH,
//! adarga proves that a non-root account with sudo can still log in with a
//! public key, and records an explicit human confirmation of a new key-only,
//! non-multiplexed SSH session plus sudo.
//!
//! The guard (`enforce`) runs on every mutating apply route, including
//! non-interactive runs. Audit and dry-run never call it and stay read-only.

use crate::system::System;

/// Default `AuthorizedKeysFile` when `sshd -T` reports none.
pub const DEFAULT_AUTHORIZED_KEYS_FILE: &str = ".ssh/authorized_keys";

/// Groups that grant sudo on the supported Ubuntu releases (and common
/// derivatives).
const SUDO_GROUPS: [&str; 3] = ["sudo", "wheel", "admin"];

/// OpenSSH public key algorithms accepted for key import.
const PUBLIC_KEY_TYPES: [&str; 7] = [
    "ssh-ed25519",
    "ssh-rsa",
    "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp384",
    "ecdsa-sha2-nistp521",
    "sk-ssh-ed25519@openssh.com",
    "sk-ecdsa-sha2-nistp256@openssh.com",
];

/// Operator confirmation of working key access before sshd is hardened.
///
/// `adarga` cannot open a remote SSH session itself, so it cannot verify
/// access: the only evidence is a human confirmation that the operator ran
/// the test from another terminal. `verified` is true only after that
/// explicit confirmation; an absent or unconfirmed value fails closed.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SshAccessConfirmation {
    /// Non-root account with sudo whose key access was tested.
    pub account: Option<String>,
    /// True only when the operator explicitly confirmed the test.
    pub verified: bool,
}

/// Result of the guided interactive pre-flight flow.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PreflightOutcome {
    /// Operator confirmed the key-only SSH test for this account.
    Approved(SshAccessConfirmation),
    /// Operator chose to skip `ssh.hardening`; remaining rules may proceed.
    SkipRule,
    /// Operator cancelled the run; nothing is applied.
    Cancelled,
}

/// UI seam for the guided flow: the CLI implements it with dialoguer, tests
/// script it deterministically.
pub trait SshAccessPrompter {
    /// Informational guidance (client commands, warnings, commands to run).
    fn show(&mut self, text: &str);
    /// Pick one option by index; `None` means the operator cancelled.
    fn choose(&mut self, prompt: &str, options: &[String]) -> Result<Option<usize>, String>;
    /// Read a free-text line; `None` means the operator cancelled.
    fn input(&mut self, prompt: &str) -> Result<Option<String>, String>;
    /// Yes/No question; `None` means the operator cancelled.
    fn confirm(&mut self, prompt: &str) -> Result<Option<bool>, String>;
}

/// Locally verifiable access facts for the selected operator account.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalAccess {
    pub account: String,
    pub home: String,
    /// Effective `AuthorizedKeysFile` locations, in OpenSSH order.
    pub authorized_keys_paths: Vec<String>,
}

#[derive(Debug, Clone)]
struct PasswdEntry {
    name: String,
    uid: u32,
    gid: u32,
    home: String,
    shell: String,
}

#[derive(Debug, Clone)]
struct GroupEntry {
    name: String,
    gid: u32,
    members: Vec<String>,
}

#[derive(Debug, Clone, Default)]
struct EffectiveSshd {
    pubkey_authentication: Option<bool>,
    allow_users: Vec<String>,
    authorized_keys_files: Vec<String>,
}

/// Validate and normalize one OpenSSH public key line. Rejects private keys,
/// multi-line input, option prefixes and unsupported algorithms so only a
/// plain public key can be appended to an `authorized_keys` file.
pub fn validate_public_key_line(line: &str) -> Result<String, String> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return Err("the public key line is empty".to_string());
    }
    if trimmed.contains('\n') || trimmed.contains('\r') {
        return Err("the public key must be a single line".to_string());
    }
    if trimmed.starts_with("-----BEGIN") {
        return Err(
            "that looks like a private key; paste the public key (`ssh-ed25519 AAAA...`)"
                .to_string(),
        );
    }
    if trimmed.chars().any(|c| c.is_control()) {
        return Err("the public key contains control characters".to_string());
    }
    let mut parts = trimmed.split_whitespace();
    let key_type = parts.next().unwrap_or_default();
    if !PUBLIC_KEY_TYPES.contains(&key_type) {
        return Err(format!(
            "unsupported public key type `{key_type}` (expected one of: {})",
            PUBLIC_KEY_TYPES.join(", ")
        ));
    }
    let Some(blob) = parts.next() else {
        return Err("the public key is missing its base64 key material".to_string());
    };
    if blob.len() < 20
        || !blob
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '='))
    {
        return Err("the public key material is not valid base64".to_string());
    }
    Ok(trimmed.to_string())
}

fn parse_passwd(content: &str) -> Vec<PasswdEntry> {
    let mut entries = Vec::new();
    for line in content.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let fields: Vec<&str> = line.split(':').collect();
        if fields.len() < 7 {
            continue;
        }
        let Ok(uid) = fields[2].parse::<u32>() else {
            continue;
        };
        let Ok(gid) = fields[3].parse::<u32>() else {
            continue;
        };
        entries.push(PasswdEntry {
            name: fields[0].to_string(),
            uid,
            gid,
            home: fields[5].to_string(),
            shell: fields[6].to_string(),
        });
    }
    entries
}

fn parse_groups(content: &str) -> Vec<GroupEntry> {
    let mut entries = Vec::new();
    for line in content.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let fields: Vec<&str> = line.split(':').collect();
        if fields.len() < 4 {
            continue;
        }
        let Ok(gid) = fields[2].parse::<u32>() else {
            continue;
        };
        entries.push(GroupEntry {
            name: fields[0].to_string(),
            gid,
            members: fields[3]
                .split(',')
                .map(str::trim)
                .filter(|m| !m.is_empty())
                .map(|m| m.to_string())
                .collect(),
        });
    }
    entries
}

fn valid_account_name(account: &str) -> bool {
    !account.is_empty()
        && account.len() <= 64
        && account
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
}

fn usable_shell(shell: &str) -> bool {
    let shell = shell.trim();
    !shell.is_empty() && !shell.ends_with("nologin") && !shell.ends_with("/false")
}

fn group_names_of(entry: &PasswdEntry, groups: &[GroupEntry]) -> Vec<String> {
    groups
        .iter()
        .filter(|g| g.gid == entry.gid || g.members.iter().any(|m| m == &entry.name))
        .map(|g| g.name.clone())
        .collect()
}

fn has_sudo(system: &dyn System, entry: &PasswdEntry, groups: &[GroupEntry]) -> bool {
    let member_of = group_names_of(entry, groups);
    if member_of
        .iter()
        .any(|name| SUDO_GROUPS.contains(&name.as_str()))
    {
        return true;
    }
    // Direct sudoers rules: `user ...` or `%group ...`.
    if let Ok(sudoers) = system.read_file("/etc/sudoers") {
        for line in sudoers.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let first = line.split_whitespace().next().unwrap_or_default();
            if first == entry.name
                || first == format!("%{}", entry.name)
                || member_of.iter().any(|g| first == format!("%{g}"))
            {
                return true;
            }
        }
    }
    let drop_in = format!("/etc/sudoers.d/{}", entry.name);
    if system.file_exists(&drop_in) {
        if let Ok(content) = system.read_file(&drop_in) {
            if content
                .lines()
                .any(|l| !l.trim().is_empty() && !l.trim().starts_with('#'))
            {
                return true;
            }
        }
    }
    // Fallback for sudoers drop-ins whose filename is not the account name
    // (for example cloud-init's `/etc/sudoers.d/90-cloud-init-users`): ask
    // sudo itself. adarga apply runs as root, so `sudo -l -U <account>`
    // lists the account's privileges without a password. Unavailable or
    // failing probes count as "no sudo" (fail closed).
    matches!(
        system.run_command(&["sudo", "-l", "-U", &entry.name]),
        Ok(output) if output.exit_code == 0
    )
}

fn passwd_entry(system: &dyn System, account: &str) -> Option<PasswdEntry> {
    let content = system.read_file("/etc/passwd").ok()?;
    parse_passwd(&content)
        .into_iter()
        .find(|entry| entry.name == account)
}

fn all_groups(system: &dyn System) -> Vec<GroupEntry> {
    system
        .read_file("/etc/group")
        .map(|content| parse_groups(&content))
        .unwrap_or_default()
}

/// Non-root accounts with sudo and a login shell, in `/etc/passwd` order.
/// `root` (and any uid 0 alias) is never offered: the hardening disables
/// root login.
pub fn sudo_accounts(system: &dyn System) -> Vec<String> {
    let Ok(passwd) = system.read_file("/etc/passwd") else {
        return Vec::new();
    };
    let groups = all_groups(system);
    parse_passwd(&passwd)
        .into_iter()
        .filter(|entry| entry.uid != 0 && entry.name != "root")
        .filter(|entry| valid_account_name(&entry.name) && usable_shell(&entry.shell))
        .filter(|entry| has_sudo(system, entry, &groups))
        .map(|entry| entry.name)
        .collect()
}

fn effective_sshd(system: &dyn System) -> Result<EffectiveSshd, String> {
    let output = system.run_command(&["sshd", "-T"]).map_err(|e| {
        format!("cannot read the effective OpenSSH configuration with `sshd -T`: {e}")
    })?;
    if output.exit_code != 0 {
        let detail = output.stderr.trim();
        return Err(format!(
            "`sshd -T` failed (exit {}) while reading the effective OpenSSH configuration{}",
            output.exit_code,
            if detail.is_empty() {
                String::new()
            } else {
                format!(": {detail}")
            }
        ));
    }
    let mut effective = EffectiveSshd::default();
    for line in output.stdout.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let mut parts = line.split_whitespace();
        let Some(key) = parts.next() else {
            continue;
        };
        let values: Vec<&str> = parts.collect();
        match key.to_ascii_lowercase().as_str() {
            "pubkeyauthentication" => {
                effective.pubkey_authentication =
                    values.first().map(|v| v.eq_ignore_ascii_case("yes"));
            }
            "allowusers" => {
                effective.allow_users = values.iter().map(|v| v.to_string()).collect();
            }
            "authorizedkeysfile" => {
                effective.authorized_keys_files = values.iter().map(|v| v.to_string()).collect();
            }
            _ => {}
        }
    }
    Ok(effective)
}

fn normalize_path(path: &str) -> String {
    let mut segments: Vec<&str> = Vec::new();
    for segment in path.split('/') {
        match segment {
            "" | "." => {}
            ".." => {
                segments.pop();
            }
            other => segments.push(other),
        }
    }
    format!("/{}", segments.join("/"))
}

fn expand_authorized_keys_token(token: &str, account: &str, home: &str) -> Option<String> {
    if token.eq_ignore_ascii_case("none") || token.is_empty() {
        return None;
    }
    let mut expanded = String::new();
    let mut chars = token.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '%' {
            match chars.next() {
                Some('h') => expanded.push_str(home),
                Some('u') => expanded.push_str(account),
                Some('%') => expanded.push('%'),
                // Unknown token expansion (e.g. `%U`, `%i`): skip the path
                // instead of guessing a location.
                _ => return None,
            }
        } else {
            expanded.push(c);
        }
    }
    if expanded.starts_with('/') {
        Some(normalize_path(&expanded))
    } else {
        Some(normalize_path(&format!("{home}/{expanded}")))
    }
}

fn authorized_keys_paths(effective: &EffectiveSshd, account: &str, home: &str) -> Vec<String> {
    let mut paths = Vec::new();
    for token in &effective.authorized_keys_files {
        if let Some(path) = expand_authorized_keys_token(token, account, home) {
            if !paths.contains(&path) {
                paths.push(path);
            }
        }
    }
    if paths.is_empty() {
        paths.push(normalize_path(&format!(
            "{home}/{DEFAULT_AUTHORIZED_KEYS_FILE}"
        )));
    }
    paths
}

fn account_has_public_key(system: &dyn System, paths: &[String]) -> bool {
    paths.iter().any(|path| {
        system
            .read_file(path)
            .map(|content| {
                content
                    .lines()
                    .any(|line| validate_public_key_line(line).is_ok())
            })
            .unwrap_or(false)
    })
}

fn allow_users_param(params: &toml::Table) -> Vec<String> {
    params
        .get("ssh")
        .and_then(|value| value.as_table())
        .and_then(|ssh| ssh.get("allow_users"))
        .and_then(|value| value.as_array())
        .map(|items| {
            items
                .iter()
                .filter_map(|item| item.as_str().map(|s| s.to_string()))
                .collect()
        })
        .unwrap_or_default()
}

fn account_allowed(patterns: &[String], account: &str) -> bool {
    patterns
        .iter()
        .any(|pattern| pattern == account || pattern.split('@').next() == Some(account))
}

/// Check every locally verifiable requirement for `account` to keep SSH
/// access after `ssh.hardening`: a non-root account with sudo and a usable
/// public key, effective OpenSSH public key authentication enabled, and
/// `AllowUsers` (rule parameter or effective `sshd -T`) not excluding it.
///
/// Returns all missing requirements in one message (fail-closed).
pub fn check_local_requirements(
    system: &dyn System,
    params: &toml::Table,
    account: Option<&str>,
) -> Result<LocalAccess, String> {
    let mut failures: Vec<String> = Vec::new();
    let Some(account) = account.map(str::trim).filter(|a| !a.is_empty()) else {
        return Err(
            "no operator account selected: choose a non-root account with sudo".to_string(),
        );
    };
    if !valid_account_name(account) {
        return Err(format!("`{account}` is not a valid account name"));
    }
    if account == "root" {
        return Err(
            "`root` is excluded: ssh.hardening disables root login; choose a non-root account with sudo"
                .to_string(),
        );
    }

    let entry = passwd_entry(system, account);
    let groups = all_groups(system);
    let effective = match effective_sshd(system) {
        Ok(effective) => Some(effective),
        Err(error) => {
            failures.push(error);
            None
        }
    };

    let mut home = String::new();
    let mut paths: Vec<String> = Vec::new();
    if let Some(entry) = &entry {
        if entry.uid == 0 || entry.name == "root" {
            return Err(
                "the selected account has uid 0: ssh.hardening disables root login; choose a non-root account with sudo"
                    .to_string(),
            );
        }
        home = normalize_path(&entry.home);
        if !usable_shell(&entry.shell) {
            failures.push(format!(
                "account `{account}` has no interactive login shell (`{}`)",
                entry.shell
            ));
        }
        if !has_sudo(system, entry, &groups) {
            failures.push(format!(
                "account `{account}` has no sudo rights (add it to sudo/wheel/admin or /etc/sudoers.d/{account}); the verification test requires sudo"
            ));
        }
        if let Some(effective) = &effective {
            paths = authorized_keys_paths(effective, account, &home);
            if !account_has_public_key(system, &paths) {
                failures.push(format!(
                    "account `{account}` has no usable public key in {}; reuse an existing key or install a public key for that account first",
                    paths.join(", ")
                ));
            }
        }
    } else {
        failures.push(format!("account `{account}` does not exist on this host"));
    }

    if let Some(effective) = &effective {
        match effective.pubkey_authentication {
            Some(true) => {}
            Some(false) => failures.push(
                "the effective OpenSSH configuration disables public key authentication (`sshd -T` reports PubkeyAuthentication no)".to_string(),
            ),
            None => failures.push(
                "could not determine PubkeyAuthentication from `sshd -T`".to_string(),
            ),
        }
        let param_allow_users = allow_users_param(params);
        if !param_allow_users.is_empty() && !account_allowed(&param_allow_users, account) {
            failures.push(format!(
                "account `{account}` is not in ssh.allow_users ({}): the rendered drop-in would exclude it",
                param_allow_users.join(" ")
            ));
        }
        if !effective.allow_users.is_empty() && !account_allowed(&effective.allow_users, account) {
            failures.push(format!(
                "the effective OpenSSH AllowUsers ({}) does not allow account `{account}`",
                effective.allow_users.join(" ")
            ));
        }
    }

    if failures.is_empty() {
        Ok(LocalAccess {
            account: account.to_string(),
            home,
            authorized_keys_paths: paths,
        })
    } else {
        Err(failures.join("; "))
    }
}

/// Enforce the `ssh.hardening` pre-flight on every mutating route.
///
/// Fails closed when the operator has not explicitly confirmed a new
/// key-only SSH test or when any locally verifiable requirement is missing;
/// the caller must then skip every mutating action (no drop-in, no reload).
pub fn enforce(
    system: &dyn System,
    params: &toml::Table,
    confirmation: Option<&SshAccessConfirmation>,
) -> Result<LocalAccess, String> {
    let Some(confirmation) = confirmation else {
        return Err(
            "ssh.hardening requires explicit confirmation of a new key-only SSH session before writing the drop-in or reloading sshd: run `adarga apply --only ssh.hardening` for the guided test, or pass --ssh-access-user <account> --ssh-access-confirmed after running it from another terminal"
                .to_string(),
        );
    };
    if !confirmation.verified {
        let who = confirmation
            .account
            .as_deref()
            .map(str::trim)
            .filter(|a| !a.is_empty())
            .unwrap_or("the operator account");
        return Err(format!(
            "the key-only SSH test for {who} has not been explicitly confirmed: adarga cannot verify a remote login itself. Run a new SSH session from another terminal forcing public key authentication without multiplexing, check sudo, then confirm it (interactive flow or --ssh-access-confirmed)"
        ));
    }
    let Some(account) = confirmation
        .account
        .as_deref()
        .map(str::trim)
        .filter(|a| !a.is_empty())
    else {
        return Err(
            "no operator account given: pass --ssh-access-user <account> (non-root with sudo) so adarga can check the key access requirements"
                .to_string(),
        );
    };
    check_local_requirements(system, params, Some(account))
}

/// Install one public key for the selected account only.
///
/// Creates the key directory (0700) and appends the public key to the
/// effective `authorized_keys` file inside the account home (0600, owned by
/// the account), deduplicating identical keys. Root's files are never
/// touched, and paths outside the account home are refused (fail-closed).
pub fn install_public_key(
    system: &dyn System,
    account: &str,
    public_key: &str,
) -> Result<String, String> {
    let key = validate_public_key_line(public_key)?;
    let account = account.trim();
    if !valid_account_name(account) {
        return Err(format!("`{account}` is not a valid account name"));
    }
    if account == "root" {
        return Err(
            "refusing to install a key for `root`: choose a non-root account with sudo".to_string(),
        );
    }
    let entry = passwd_entry(system, account)
        .ok_or_else(|| format!("account `{account}` does not exist on this host"))?;
    if entry.uid == 0 || entry.name == "root" {
        return Err(
            "refusing to install a key for a uid 0 account: choose a non-root account with sudo"
                .to_string(),
        );
    }
    let groups = all_groups(system);
    if !has_sudo(system, &entry, &groups) {
        return Err(format!(
            "refusing to install a key for `{account}`: the account has no sudo rights"
        ));
    }
    let effective = effective_sshd(system)?;
    let home = normalize_path(&entry.home);
    let paths = authorized_keys_paths(&effective, account, &home);
    let home_prefix = format!("{home}/");
    let Some(path) = paths.iter().find(|p| p.starts_with(&home_prefix)) else {
        return Err(format!(
            "the effective AuthorizedKeysFile for `{account}` ({}) is outside the account home ({home}); install the public key manually and re-run",
            paths.join(", ")
        ));
    };
    let existing = system.read_file(path).unwrap_or_default();
    if existing.lines().any(|line| line.trim() == key) {
        return Ok(format!("public key already present in {path}"));
    }
    let parent = path
        .rsplit_once('/')
        .map(|(dir, _)| dir.to_string())
        .unwrap_or_else(|| home.clone());
    system
        .create_dir_all(&parent)
        .map_err(|e| format!("creating {parent}: {e}"))?;
    system
        .set_dir_mode(&parent, 0o700)
        .map_err(|e| format!("setting mode 0700 on {parent}: {e}"))?;
    let mut content = existing;
    if !content.is_empty() && !content.ends_with('\n') {
        content.push('\n');
    }
    content.push_str(&key);
    content.push('\n');
    let group = groups
        .iter()
        .find(|g| g.gid == entry.gid)
        .map(|g| g.name.clone())
        .unwrap_or_else(|| account.to_string());
    system
        .write_file_meta(path, &content, Some(0o600), Some((account, &group)))
        .map_err(|e| format!("writing {path}: {e}"))?;
    Ok(format!("installed public key in {path}"))
}

/// Client-side commands that create a dedicated Ed25519 key and print its
/// public half. The private key never leaves the client machine.
pub fn client_key_commands(account: &str, server: &str) -> Vec<String> {
    vec![
        format!(
            "ssh-keygen -t ed25519 -a 64 -C \"adarga ssh {account}@{server}\" -f ~/.ssh/id_ed25519_adarga"
        ),
        "cat ~/.ssh/id_ed25519_adarga.pub".to_string(),
    ]
}

/// Commands the operator runs from ANOTHER terminal to prove that a new,
/// key-only, non-multiplexed SSH session plus sudo works. The current
/// session must stay open until this succeeds again after the reload.
pub fn verification_commands(account: &str, server: &str, identity_file: &str) -> Vec<String> {
    vec![format!(
        "ssh -o PubkeyAuthentication=yes -o PreferredAuthentications=publickey -o PasswordAuthentication=no -o KbdInteractiveAuthentication=no -o IdentitiesOnly=yes -o ControlMaster=no -o ControlPath=none -o ControlPersist=no -i {identity_file} {account}@{server} 'sudo id -u'"
    )]
}

fn server_name(system: &dyn System) -> String {
    system
        .read_file("/etc/hostname")
        .ok()
        .map(|name| name.trim().to_string())
        .filter(|name| !name.is_empty())
        .unwrap_or_else(|| "<server>".to_string())
}

enum KeyChoice {
    KeepExisting,
    Install,
    GenerateOnClient,
    Skip,
    Cancel,
}

fn offer_skip_or_cancel(
    prompter: &mut dyn SshAccessPrompter,
    reason: &str,
) -> Result<PreflightOutcome, String> {
    prompter.show(reason);
    let options = vec![
        "Skip ssh.hardening for now and apply the remaining rules".to_string(),
        "Cancel the run without applying anything".to_string(),
    ];
    match prompter.choose("What do you want to do?", &options)? {
        Some(0) => Ok(PreflightOutcome::SkipRule),
        _ => Ok(PreflightOutcome::Cancelled),
    }
}

/// Guided pre-flight for interactive `apply`: choose a non-root account
/// with sudo, reuse an existing public key or install/create one for that
/// account only, then require the operator to run and confirm a new
/// key-only SSH login plus sudo from another terminal. Local requirements
/// are checked before asking for confirmation; when the key is not ready
/// the operator can skip the rule or cancel the run.
pub fn run_interactive_flow(
    system: &dyn System,
    params: &toml::Table,
    prompter: &mut dyn SshAccessPrompter,
) -> Result<PreflightOutcome, String> {
    let accounts = sudo_accounts(system);
    if accounts.is_empty() {
        return offer_skip_or_cancel(
            prompter,
            "No non-root account with sudo and a login shell was found. root is excluded because ssh.hardening disables root login. Create a non-root sudo account first, or skip ssh.hardening.",
        );
    }
    prompter.show(
        "ssh.hardening disables root login and password authentication. Before the drop-in is written or sshd reloaded, adarga needs a non-root account with sudo that can log in with a public key.",
    );
    let Some(index) = prompter.choose(
        "Select the non-root account with sudo that will keep SSH access",
        &accounts,
    )?
    else {
        return Ok(PreflightOutcome::Cancelled);
    };
    let account = accounts
        .get(index)
        .cloned()
        .ok_or_else(|| "invalid account selection".to_string())?;
    let server = server_name(system);

    loop {
        let Some(entry) = passwd_entry(system, &account) else {
            return offer_skip_or_cancel(
                prompter,
                &format!("account `{account}` does not exist on this host."),
            );
        };
        let effective = match effective_sshd(system) {
            Ok(effective) => effective,
            Err(error) => {
                return offer_skip_or_cancel(
                    prompter,
                    &format!("{error}. ssh.hardening cannot be applied safely without the effective OpenSSH configuration."),
                );
            }
        };
        let home = normalize_path(&entry.home);
        let paths = authorized_keys_paths(&effective, &account, &home);
        let has_key = account_has_public_key(system, &paths);
        let primary_path = paths
            .first()
            .cloned()
            .unwrap_or_else(|| format!("{home}/{DEFAULT_AUTHORIZED_KEYS_FILE}"));

        let mut options: Vec<String> = Vec::new();
        let mut choices: Vec<KeyChoice> = Vec::new();
        if has_key {
            options.push(format!("Reuse the existing public key in {primary_path}"));
            choices.push(KeyChoice::KeepExisting);
        }
        options.push(
            "Install a public key for this account (paste an existing or newly generated public key)"
                .to_string(),
        );
        choices.push(KeyChoice::Install);
        options.push("Generate a new Ed25519 key on the client (show commands first)".to_string());
        choices.push(KeyChoice::GenerateOnClient);
        options.push("Skip ssh.hardening for now and apply the remaining rules".to_string());
        choices.push(KeyChoice::Skip);
        options.push("Cancel the run without applying anything".to_string());
        choices.push(KeyChoice::Cancel);

        let Some(picked) = prompter.choose(
            &format!("How should adarga confirm key access for {account}?"),
            &options,
        )?
        else {
            return Ok(PreflightOutcome::Cancelled);
        };
        let Some(choice) = choices.get(picked) else {
            return Ok(PreflightOutcome::Cancelled);
        };
        match choice {
            KeyChoice::Cancel => return Ok(PreflightOutcome::Cancelled),
            KeyChoice::Skip => return Ok(PreflightOutcome::SkipRule),
            KeyChoice::KeepExisting => {
                if !has_key {
                    prompter.show(&format!(
                        "No usable public key was found in {primary_path}; install one for {account}."
                    ));
                    continue;
                }
                prompter.show(&format!(
                    "Reusing the existing public key in {primary_path}."
                ));
            }
            KeyChoice::Install | KeyChoice::GenerateOnClient => {
                if matches!(choice, KeyChoice::GenerateOnClient) {
                    let commands = client_key_commands(&account, &server);
                    prompter.show(&format!(
                        "On the client machine (never copy the private key to the server):\n  {}\n  {}",
                        commands[0], commands[1]
                    ));
                }
                let Some(pasted) = prompter.input(
                    "Paste the OpenSSH public key line (`ssh-ed25519 AAAA... comment`), or leave it empty to go back",
                )?
                else {
                    return Ok(PreflightOutcome::Cancelled);
                };
                if pasted.trim().is_empty() {
                    continue;
                }
                match install_public_key(system, &account, &pasted) {
                    Ok(message) => prompter.show(&message),
                    Err(error) => {
                        prompter.show(&format!(
                            "Could not install the public key for {account}: {error}"
                        ));
                        continue;
                    }
                }
            }
        }

        if let Err(error) = check_local_requirements(system, params, Some(&account)) {
            let bullet = error
                .split("; ")
                .map(|line| format!("  - {line}"))
                .collect::<Vec<_>>()
                .join("\n");
            return offer_skip_or_cancel(
                prompter,
                &format!("Local requirements for `{account}` are not met:\n{bullet}\nssh.hardening cannot be applied until they are satisfied."),
            );
        }

        let commands = verification_commands(&account, &server, "~/.ssh/id_ed25519_adarga");
        prompter.show(&format!(
            "Verify from ANOTHER terminal while this session stays open. It must be a NEW SSH connection (no shared multiplexing socket) that forces public key authentication and must run sudo:\n  {}\nExpected output: 0. adarga cannot open that remote session itself: your answer is a human confirmation, not a verification performed by adarga.",
            commands[0]
        ));
        let Some(confirmed) = prompter.confirm(&format!(
            "Did that new key-only SSH session for {account} succeed and print 0 from sudo?"
        ))?
        else {
            return Ok(PreflightOutcome::Cancelled);
        };
        if !confirmed {
            return offer_skip_or_cancel(
                prompter,
                "The key-only SSH test was not confirmed, so ssh.hardening will not be applied.",
            );
        }
        return Ok(PreflightOutcome::Approved(SshAccessConfirmation {
            account: Some(account),
            verified: true,
        }));
    }
}

#[cfg(test)]
mod tests;
