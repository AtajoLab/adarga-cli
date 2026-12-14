// SPDX-License-Identifier: Apache-2.0
//! `adarga update`: self-update from the AtajoLab/adarga-cli GitHub
//! releases, and the cached new-version notice used by `adarga doctor`.
//!
//! Design rules:
//! - The running binary is only ever replaced by an atomic `rename` of a
//!   fully downloaded and checksum-verified file; a failure at any earlier
//!   step leaves the current binary runnable and no temp files behind.
//! - All network access lives behind the [`ReleaseClient`] trait so tests
//!   run against a local HTTP server and never hit GitHub.
//! - The critical commands (`audit`, `apply`, `verify`, `rollback`,
//!   `report`, `rules`) never call into this module; only `update` and the
//!   cached notice in `doctor` do.

use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use anyhow::{anyhow, Context, Result};
use serde::Deserialize;
use sha2::{Digest, Sha256};

pub mod client;
pub mod versions;

pub use client::UreqReleaseClient;
pub use versions::{normalize_tag, Version};

/// Suffix of the saved previous binary next to the current one.
const PREV_SUFFIX: &str = ".prev";
/// Name of the checksum asset in every release (same as `install.sh`).
const SUMS_ASSET: &str = "SHA256SUMS";
/// How long a cached update check stays fresh.
const CACHE_TTL: Duration = Duration::from_secs(24 * 60 * 60);
/// Upper bound for the cached notice check (shorter than the 10s used by
/// `adarga update` itself so `doctor` never feels slow).
const NOTICE_TIMEOUT: Duration = Duration::from_secs(3);
/// Cache file name under the state root.
const CACHE_FILE: &str = "update-check.json";
/// Test-only override for the GitHub API base URL (documented as such).
pub const ENV_API_URL: &str = "ADARGA_RELEASE_API_URL";
/// Test-only override for the release download base URL (documented as
/// such); mirrors the `releases/latest/download` base used by
/// `install.sh`.
pub const ENV_DOWNLOAD_URL: &str = "ADARGA_RELEASE_DOWNLOAD_URL";
/// Test-only override for the executable adarga updates (documented as
/// such); unset in production, where the running binary itself is the
/// target.
pub const ENV_CURRENT_EXE: &str = "ADARGA_CURRENT_EXE";
/// Set to `1` to disable the background new-version notice.
pub const ENV_NO_UPDATE_CHECK: &str = "ADARGA_NO_UPDATE_CHECK";

/// Exit code of `adarga update` (and `--check`) on errors: one clear
/// line, never a panic.
pub const EXIT_UPDATE_ERROR: i32 = 1;
/// Exit code for `adarga update --check` when a newer version exists.
pub const EXIT_UPDATE_AVAILABLE: i32 = 10;

/// Success (also returned by `--check` when up to date).
const EXIT_OK: i32 = 0;

/// Minimal GitHub release metadata consumed from
/// `/repos/{owner}/{repo}/releases/latest` (and `/releases/tags/{tag}`).
/// Drafts and pre-releases are only reachable through the tag endpoint;
/// installing one via `--version` is an explicit user choice.
#[derive(Debug, Clone, Deserialize)]
pub struct Release {
    #[serde(default)]
    pub tag_name: Option<String>,
}

impl Release {
    /// Release version derived from the tag, or an error for releases
    /// without a usable tag.
    pub fn version(&self) -> Result<Version> {
        let tag = self
            .tag_name
            .as_deref()
            .ok_or_else(|| anyhow!("release has no tag_name"))?;
        Version::parse(tag).with_context(|| format!("release tag `{tag}` is not a valid version"))
    }
}

/// Outcome of comparing the running version against a release.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CheckOutcome {
    UpToDate { current: Version, latest: Version },
    UpdateAvailable { current: Version, latest: Version },
}

impl CheckOutcome {
    pub fn update_available(&self) -> bool {
        matches!(self, CheckOutcome::UpdateAvailable { .. })
    }

    pub fn current(&self) -> &Version {
        match self {
            CheckOutcome::UpToDate { current, .. }
            | CheckOutcome::UpdateAvailable { current, .. } => current,
        }
    }

    pub fn latest(&self) -> &Version {
        match self {
            CheckOutcome::UpToDate { latest, .. }
            | CheckOutcome::UpdateAvailable { latest, .. } => latest,
        }
    }
}

/// One downloadable asset of a release.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Asset {
    pub name: String,
    pub url: String,
}

/// Everything needed to install a release: its version, the binary asset
/// for this platform and the SHA256SUMS asset.
#[derive(Debug, Clone)]
pub struct ReleaseAssets {
    pub version: Version,
    pub binary: Asset,
    pub sums: Asset,
}

/// Which release to install.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Target {
    Latest,
    Tag(String),
}

/// The network face of a GitHub release, behind a trait so tests use a
/// local server instead of GitHub. All methods fail on their own timeouts.
pub trait ReleaseClient {
    /// Fetch the latest published release metadata.
    fn latest_release(&self) -> Result<Release>;
    /// Fetch a specific release by tag (e.g. `v0.2.0`).
    fn release_by_tag(&self, tag: &str) -> Result<Release>;
    /// Download one asset fully into memory.
    fn download(&self, asset: &Asset) -> Result<Vec<u8>>;
}

/// Resolve the release to act on (latest or an explicit tag).
pub fn resolve_release(client: &dyn ReleaseClient, target: &Target) -> Result<Release> {
    match target {
        Target::Latest => client.latest_release(),
        Target::Tag(tag) => client.release_by_tag(tag),
    }
}

/// Compare `current` with the resolved release.
pub fn check(client: &dyn ReleaseClient, target: &Target, current: &str) -> Result<CheckOutcome> {
    let release = resolve_release(client, target)?;
    check_release(&release, current)
}

/// Compare `current` against an already fetched release.
pub fn check_release(release: &Release, current: &str) -> Result<CheckOutcome> {
    let current = Version::parse(current)
        .with_context(|| format!("running version `{current}` is not valid"))?;
    let latest = release.version()?;
    if latest > current {
        Ok(CheckOutcome::UpdateAvailable { current, latest })
    } else {
        Ok(CheckOutcome::UpToDate { current, latest })
    }
}

/// Options for installing a release over the running executable.
#[derive(Debug, Clone)]
pub struct InstallOptions {
    /// Executable to replace (usually `std::env::current_exe()`).
    pub exe: PathBuf,
    /// Where to leave the previous binary (`<exe>.prev` by default).
    pub prev: PathBuf,
}

/// Whether the test-only environment overrides may apply. They are
/// ignored whenever the effective user is root: with a sudoers
/// configuration that preserves the environment (`env_keep`, `SETENV`,
/// `sudo -E`), a non-root user could otherwise point a `sudo adarga
/// update` at an attacker-controlled server (API and SHA256SUMS come
/// from the same overridden base, so the checksum would anchor
/// nothing) or, via `ADARGA_CURRENT_EXE`, redirect root's write target.
/// Tests and non-root users are unaffected.
pub fn overrides_allowed() -> bool {
    let euid = unsafe { libc::geteuid() };
    euid != 0
}

impl Default for InstallOptions {
    fn default() -> Self {
        // Production target: the running binary itself. The test-only
        // ADARGA_CURRENT_EXE override redirects it to a sandbox copy,
        // and is ignored under root (see [`overrides_allowed`]).
        let exe = if overrides_allowed() {
            std::env::var_os(ENV_CURRENT_EXE)
                .map(PathBuf::from)
                .or_else(|| std::env::current_exe().ok())
                .unwrap_or_else(|| PathBuf::from("adarga"))
        } else {
            std::env::current_exe().unwrap_or_else(|_| PathBuf::from("adarga"))
        };
        let prev = prev_path(&exe);
        InstallOptions { exe, prev }
    }
}

/// Path of the saved previous binary for `exe`.
pub fn prev_path(exe: &Path) -> PathBuf {
    let mut name = exe
        .file_name()
        .map(|n| n.to_os_string())
        .unwrap_or_else(|| "adarga".into());
    name.push(PREV_SUFFIX);
    exe.with_file_name(name)
}

/// Detect and resolve an interrupted swap: if a previous crash (or
/// SIGKILL) left `exe` missing while `prev` exists, restore `prev` to
/// `exe` so the install path always holds a runnable binary before the
/// new operation starts.
fn recover_interrupted_swap(options: &InstallOptions) -> Result<()> {
    let (exe, prev) = (&options.exe, &options.prev);
    if exe.symlink_metadata().is_ok() || !prev.is_file() {
        return Ok(());
    }
    std::fs::rename(prev, exe).with_context(|| {
        format!(
            "an interrupted update left {} missing; restoring the backup from {} failed",
            exe.display(),
            prev.display()
        )
    })?;
    set_mode_0755(exe).ok();
    Ok(())
}

/// Map the running platform to the release asset name, mirroring
/// `install.sh` (Linux x86_64 and aarch64 only).
pub fn asset_name_for_platform(os: &str, arch: &str) -> Result<&'static str> {
    match (os, arch) {
        ("linux", "x86_64") => Ok("adarga-x86_64-unknown-linux-musl"),
        ("linux", "aarch64") => Ok("adarga-aarch64-unknown-linux-musl"),
        _ => Err(anyhow!(
            "unsupported platform {os}-{arch}: release binaries exist only for Linux x86_64 and aarch64"
        )),
    }
}

/// Parse the expected hash for `asset` out of a `SHA256SUMS` payload
/// (`<sha256>  <name>` lines, same format `sha256sum` writes).
pub fn expected_checksum(sums: &[u8], asset: &str) -> Result<String> {
    let text = std::str::from_utf8(sums).context("SHA256SUMS is not valid UTF-8")?;
    for line in text.lines() {
        let line = line.trim_end_matches('\r');
        // sha256sum allows one or two spaces; both modes put '*' before
        // the name in binary mode.
        let (hash, name) = line
            .split_once(' ')
            .or_else(|| line.split_once('*'))
            .ok_or_else(|| anyhow!("malformed SHA256SUMS line: {line:?}"))?;
        let name = name.trim_start_matches([' ', '*']);
        if name == asset {
            let hash = hash.trim();
            if hash.len() != 64 || !hash.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(anyhow!("malformed checksum for {asset}: {hash}"));
            }
            return Ok(hash.to_ascii_lowercase());
        }
    }
    Err(anyhow!("{asset} is not listed in SHA256SUMS"))
}

/// SHA-256 hex digest of `data`.
pub fn sha256_hex(data: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut hasher = Sha256::new();
    hasher.update(data);
    let digest = hasher.finalize();
    let mut out = String::with_capacity(64);
    for byte in digest {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// Verify a downloaded asset against its SHA256SUMS entry.
pub fn verify_checksum(data: &[u8], sums: &[u8], asset: &str) -> Result<()> {
    let expected = expected_checksum(sums, asset)?;
    let actual = sha256_hex(data);
    if !expected.eq_ignore_ascii_case(&actual) {
        return Err(anyhow!(
            "checksum mismatch for {asset}:\n  expected: {expected}\n  actual:   {actual}\nThe download may be corrupted or tampered with. Not installing."
        ));
    }
    Ok(())
}

/// Install `release` over the running executable.
///
/// Atomicity: the new binary is written to a fresh temp file in the same
/// directory as `exe` (so `rename` stays on one filesystem), made 0755,
/// checksum-verified as a whole and only then renamed over `exe`. The
/// previous binary is kept at `options.prev` (0755) for `--undo`. Any
/// failure before the rename removes the temp file and leaves the current
/// binary untouched.
pub fn install(
    client: &dyn ReleaseClient,
    target: &Target,
    release: &Release,
    options: &InstallOptions,
) -> Result<()> {
    let assets = client::resolve_assets(target, release)?;
    install_assets(client, &assets, options)
}

/// Install already-resolved assets (the testable core of [`install`]).
fn install_assets(
    client: &dyn ReleaseClient,
    assets: &ReleaseAssets,
    options: &InstallOptions,
) -> Result<()> {
    recover_interrupted_swap(options)?;
    ensure_writable(&options.exe)?;

    let binary = client.download(&assets.binary)?;
    let sums = client.download(&assets.sums)?;
    verify_checksum(&binary, &sums, &assets.binary.name)?;

    // Stage the verified payload next to the target, then swap.
    let staging = write_staging_file(&options.exe, &binary)?;
    match swap_binary(&options.exe, &staging, &options.prev) {
        Ok(()) => Ok(()),
        Err(error) => {
            // Best-effort cleanup; the original binary is still in place.
            let _ = std::fs::remove_file(&staging);
            Err(error)
        }
    }
}

/// Restore the previously saved binary (`adarga update --undo`).
pub fn undo(options: &InstallOptions) -> Result<()> {
    recover_interrupted_swap(options)?;
    let prev = &options.prev;
    if !prev.is_file() {
        return Err(anyhow!(
            "no previous binary at {} (nothing to undo)",
            prev.display()
        ));
    }
    ensure_writable(&options.exe)?;
    let staging = write_staging_file(&options.exe, &std::fs::read(prev)?)?;
    match swap_binary(&options.exe, &staging, prev) {
        Ok(()) => Ok(()),
        Err(error) => {
            let _ = std::fs::remove_file(&staging);
            Err(error)
        }
    }
}

/// Fail early with a clear message when the user cannot replace the
/// binary (typical for `/usr/local/bin` as non-root), or when the
/// directory is writable by group or others: `adarga.prev` lives next
/// to the binary and a peer-writable directory would let another local
/// user pre-plant a payload that `--undo` (or a later update's backup
/// rotation) installs.
fn ensure_writable(exe: &Path) -> Result<()> {
    if exe.is_file() && !writable(exe) {
        return Err(anyhow!(
            "cannot write {}: root is required to update adarga (run: sudo adarga update)",
            exe.display()
        ));
    }
    // The rename also needs a writable directory; check it explicitly so
    // the message appears before any download.
    if let Some(dir) = exe.parent().filter(|d| !d.as_os_str().is_empty()) {
        if !writable_dir(dir) {
            return Err(anyhow!(
                "cannot write to {}: root is required to update adarga (run: sudo adarga update)",
                dir.display()
            ));
        }
        let (group_writable, world_writable) = dir_writable_by(dir);
        if group_writable || world_writable {
            return Err(anyhow!(
                "refusing to update: {} is writable by {} (mode {:#o}); adarga.prev and the staged binary would be trustable only by their owner. Fix the permissions (e.g. chmod go-w {}) and retry",
                dir.display(),
                if group_writable && world_writable { "group or others" } else if group_writable { "group" } else { "others" },
                {
                    use std::os::unix::fs::MetadataExt;
                    std::fs::metadata(dir)
                        .map(|m| m.mode() & 0o777)
                        .unwrap_or(0)
                },
                dir.display()
            ));
        }
    }
    Ok(())
}

/// Whether the directory is writable by group and/or others.
fn dir_writable_by(dir: &Path) -> (bool, bool) {
    match std::fs::metadata(dir) {
        Ok(meta) => {
            use std::os::unix::fs::MetadataExt;
            let mode = meta.mode();
            (mode & 0o020 != 0, mode & 0o002 != 0)
        }
        Err(_) => (true, true),
    }
}

/// Whether the current user may write this file. Uses `access(2)`, not
/// an open probe: opening a *running* executable for writing fails with
/// ETXTBSY even with permission, and the update itself only ever renames
/// over the file.
fn writable(path: &Path) -> bool {
    use std::ffi::CString;
    let Ok(cpath) = CString::new(path.as_os_str().as_encoded_bytes()) else {
        return false;
    };
    // SAFETY: cpath is a valid NUL-terminated string; access only reads it.
    unsafe { libc::access(cpath.as_ptr(), libc::W_OK) == 0 }
}

/// Whether the current user may create files in this directory.
fn writable_dir(dir: &Path) -> bool {
    use std::ffi::CString;
    let Ok(cdir) = CString::new(dir.as_os_str().as_encoded_bytes()) else {
        return false;
    };
    // SAFETY: cdir is a valid NUL-terminated string; access only reads it.
    unsafe { libc::access(cdir.as_ptr(), libc::W_OK | libc::X_OK) == 0 }
}

/// Write `data` to a unique temporary file in `dir` with mode `mode`,
/// created with `create_new` (so an existing symlink or file at any
/// candidate name is never followed or truncated), fsynced, and cleaned
/// up on every error path: a failed write or permission fix removes the
/// partial file before returning.
fn write_temp_file(dir: &Path, prefix: &str, data: &[u8], mode: u32) -> Result<PathBuf> {
    use std::io::Write;
    use std::os::unix::fs::PermissionsExt;
    let unique = std::process::id() as u64
        ^ (SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map(|d| d.subsec_nanos() as u64)
            .unwrap_or(0));
    for attempt in 0..64u64 {
        let temp = dir.join(format!("{prefix}{unique:x}-{attempt}"));
        let mut file = match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temp)
        {
            Ok(file) => file,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => {
                return Err(e).with_context(|| format!("creating temp file {}", temp.display()))
            }
        };
        let write_result = (|| -> Result<()> {
            file.write_all(data)
                .with_context(|| format!("writing temp file {}", temp.display()))?;
            file.sync_all().ok();
            file.set_permissions(std::fs::Permissions::from_mode(mode))
                .with_context(|| format!("setting mode {mode:o} on {}", temp.display()))?;
            Ok(())
        })();
        drop(file);
        if let Err(error) = write_result {
            let _ = std::fs::remove_file(&temp);
            return Err(error);
        }
        return Ok(temp);
    }
    Err(anyhow!(
        "could not create a unique temp file in {}",
        dir.display()
    ))
}

/// Stage the new binary next to `exe` (same directory, so the later
/// rename stays on one filesystem).
fn write_staging_file(exe: &Path, data: &[u8]) -> Result<PathBuf> {
    let dir = exe
        .parent()
        .filter(|d| !d.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let prefix = format!(
        ".{}.new-",
        exe.file_name().and_then(|n| n.to_str()).unwrap_or("adarga")
    );
    write_temp_file(dir, &prefix, data, 0o755)
}

fn set_mode_0755(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let perms = std::fs::metadata(path)?.permissions();
    let corrected = std::fs::Permissions::from_mode(0o755);
    if perms != corrected {
        std::fs::set_permissions(path, corrected)
            .with_context(|| format!("setting mode 0755 on {}", path.display()))?;
    }
    Ok(())
}

/// Move `staging` over `exe`, keeping the old binary at `prev`.
fn swap_binary(exe: &Path, staging: &Path, prev: &Path) -> Result<()> {
    // Save the current binary first (best effort: a missing previous
    // backup must not block the update itself).
    if exe.is_file() {
        if let Err(error) = std::fs::rename(exe, prev) {
            // `rename` would replace a symlink at `prev` wholesale, but
            // the copy fallback would follow it and write through it;
            // drop any such symlink first so the backup is always a
            // fresh, own file.
            if prev.symlink_metadata().is_ok() {
                let _ = std::fs::remove_file(prev);
            }
            if std::fs::copy(exe, prev).is_ok() {
                set_mode_0755(prev).ok();
            }
            if !prev.is_file() {
                return Err(error)
                    .with_context(|| format!("saving previous binary to {}", prev.display()));
            }
        }
    }
    match std::fs::rename(staging, exe) {
        Ok(()) => {
            set_mode_0755(prev).ok();
            Ok(())
        }
        Err(error) => {
            // Put the original back so the binary stays runnable.
            if prev.is_file() {
                let _ = std::fs::rename(prev, exe);
            }
            Err(error).with_context(|| format!("replacing {}", exe.display()))
        }
    }
}

/// Cached notice state, persisted as
/// `<state-root>/update-check.json` (world-readable, only the latest
/// version and the check time).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct UpdateCheckCache {
    pub latest: String,
    /// Seconds since the Unix epoch of the check.
    pub checked_at: u64,
}

/// Load the cache from `<state-root>/update-check.json`, if present.
pub fn load_cache(state_root: &Path) -> Option<UpdateCheckCache> {
    let text = std::fs::read_to_string(state_root.join(CACHE_FILE)).ok()?;
    serde_json::from_str(&text).ok()
}

/// Persist the cache world-readable (only the version and time).
///
/// Written through a fresh temporary file (never following an existing
/// symlink at the target) and renamed over the final path, so a crash
/// never leaves a partial file and a planted symlink is replaced, not
/// followed.
pub fn store_cache(state_root: &Path, cache: &UpdateCheckCache) -> Result<()> {
    std::fs::create_dir_all(state_root)
        .with_context(|| format!("creating state root {}", state_root.display()))?;
    let path = state_root.join(CACHE_FILE);
    let text = serde_json::to_string(cache)?;
    let temp = write_temp_file(
        state_root,
        ".update-check.json-new-",
        text.as_bytes(),
        0o644,
    )?;
    if let Err(error) = std::fs::rename(&temp, &path) {
        let _ = std::fs::remove_file(&temp);
        return Err(error).with_context(|| format!("writing {}", path.display()));
    }
    Ok(())
}

/// Whether the update notice is disabled by `ADARGA_NO_UPDATE_CHECK=1`.
pub fn notice_disabled_by_env() -> bool {
    std::env::var_os(ENV_NO_UPDATE_CHECK)
        .map(|v| v == "1" || v == "true")
        .unwrap_or(false)
}

/// Whether the update notice is disabled by
/// `[update] check = false` in the host config table.
pub fn notice_disabled_by_config(config: &toml::Table) -> bool {
    config
        .get("update")
        .and_then(|v| v.as_table())
        .and_then(|t| t.get("check"))
        .and_then(|v| v.as_bool())
        == Some(false)
}

/// Whether the cache is fresh enough to answer without network.
fn cache_is_fresh(cache: &UpdateCheckCache, now: SystemTime) -> bool {
    let checked = SystemTime::UNIX_EPOCH
        .checked_add(Duration::from_secs(cache.checked_at))
        .unwrap_or(SystemTime::UNIX_EPOCH);
    now.duration_since(checked)
        .map(|age| age < CACHE_TTL)
        .unwrap_or(true)
}

/// The new-version notice for `adarga doctor` and the panel overview.
///
/// Contract: never performs network on the critical commands (only
/// `doctor` and the panel call this), never fails the command (errors
/// return `Notice::None` or a cached answer), never runs longer than
/// [`NOTICE_TIMEOUT`], and runs at most once every 24 hours per state
/// root. Returns the notice line to print, if any.
pub fn check_cached(state_root: &Path, config: &toml::Table) -> Notice {
    if notice_disabled_by_env() || notice_disabled_by_config(config) {
        return Notice::None;
    }
    let client = UreqReleaseClient::with_timeout(NOTICE_TIMEOUT);
    check_cached_with(&client, state_root, SystemTime::now())
}

/// Testable core of [`check_cached`] with an injected client and clock.
fn check_cached_with(client: &dyn ReleaseClient, state_root: &Path, now: SystemTime) -> Notice {
    if let Some(cache) = load_cache(state_root) {
        if cache_is_fresh(&cache, now) {
            return classify_cached(&cache.latest);
        }
    }
    // Stale or missing cache: one bounded network check. Any failure
    // (including timeout) degrades to `None`, never an error.
    match check(client, &Target::Latest, env!("CARGO_PKG_VERSION")) {
        Ok(outcome) => {
            let cache = UpdateCheckCache {
                latest: outcome.latest().to_string(),
                checked_at: now
                    .duration_since(SystemTime::UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0),
            };
            // A read-only state root must not break the notice.
            let _ = store_cache(state_root, &cache);
            if outcome.update_available() {
                Notice::Available(outcome.latest().clone())
            } else {
                Notice::None
            }
        }
        Err(_) => Notice::None,
    }
}

/// Classify a cached latest version against the running one (no network).
fn classify_cached(latest: &str) -> Notice {
    match (
        Version::parse(latest),
        Version::parse(env!("CARGO_PKG_VERSION")),
    ) {
        (Ok(latest), Ok(current)) if latest > current => Notice::Available(latest),
        _ => Notice::None,
    }
}

/// Result of the cached notice check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Notice {
    /// Nothing to show (up to date, disabled, or the check failed).
    None,
    /// A newer release exists; the line is rendered by the caller with
    /// [`notice_line`].
    Available(Version),
}

impl Notice {
    /// The ready-to-print line, or `None`.
    pub fn line(&self) -> Option<String> {
        match self {
            Notice::None => None,
            Notice::Available(version) => Some(format!(
                "Update available: {version} (run: sudo adarga update)"
            )),
        }
    }
}

/// Read a whole response body (bounded by the caller's timeout).
pub(crate) fn read_to_end_limited(reader: impl Read, limit: usize) -> Result<Vec<u8>> {
    let mut buffer = Vec::new();
    let mut reader = reader.take(limit as u64 + 1);
    reader
        .read_to_end(&mut buffer)
        .context("reading response body")?;
    if buffer.len() > limit {
        return Err(anyhow!("response body exceeds {} bytes", limit));
    }
    Ok(buffer)
}

/// Options of the `adarga update` subcommand (mirrors the CLI flags).
#[derive(Debug, Clone, Default)]
pub struct UpdateOptions {
    /// Only report; never download (`--check`).
    pub check: bool,
    /// `text` (default) or `json`; `json` is only valid with `--check`.
    pub format: String,
    /// Install this release tag instead of the latest (`--version`).
    pub version: Option<String>,
    /// Restore the previously saved binary (`--undo`).
    pub undo: bool,
}

/// Run the `adarga update` subcommand and return its exit code.
///
/// Errors print one clear line on stderr and exit 1; the running binary
/// is never left broken by a failed update.
pub fn run_command(options: UpdateOptions) -> i32 {
    match run_update(&options) {
        Ok(code) => code,
        Err(error) => {
            // Full anyhow chain, single line per cause.
            eprintln!("error: {error:#}");
            EXIT_UPDATE_ERROR
        }
    }
}

fn run_update(options: &UpdateOptions) -> Result<i32> {
    if options.format == "json" && !options.check {
        return Err(anyhow!("--format json is only supported with --check"));
    }
    let install_options = InstallOptions::default();

    if options.undo {
        undo(&install_options)?;
        println!(
            "Swapped back to the previous binary ({} -> {})",
            install_options.prev.display(),
            install_options.exe.display()
        );
        println!(
            "The binary it replaced is now kept as adarga.prev: run `adarga update --undo` again to re-apply the update (undo toggles back and forth)."
        );
        return Ok(EXIT_OK);
    }

    let target = match &options.version {
        Some(tag) => Target::Tag(normalize_tag(tag)?),
        None => Target::Latest,
    };
    let client = UreqReleaseClient::new();
    let release = resolve_release(&client, &target)?;
    let outcome = check_release(&release, env!("CARGO_PKG_VERSION"))?;

    if options.check {
        report_check(&outcome, &options.format)?;
        return Ok(if outcome.update_available() {
            EXIT_UPDATE_AVAILABLE
        } else {
            EXIT_OK
        });
    }

    if !outcome.update_available() && options.version.is_none() {
        // Never download when the latest release is not newer.
        println!("adarga is up to date ({}).", outcome.current());
        return Ok(EXIT_OK);
    }

    let assets = client::resolve_assets(&target, &release)?;
    println!(
        "Downloading {} (release {})...",
        assets.binary.name, assets.version
    );
    install(&client, &target, &release, &install_options)?;
    println!(
        "Updated adarga: {} -> {}",
        outcome.current(),
        assets.version
    );
    println!(
        "Previous binary kept at {} (undo: adarga update --undo)",
        install_options.prev.display()
    );
    Ok(EXIT_OK)
}

/// Report the `--check` outcome as plain text or JSON.
fn report_check(outcome: &CheckOutcome, format: &str) -> Result<()> {
    match format {
        "json" => {
            let json = serde_json::json!({
                "current": outcome.current().to_string(),
                "latest": outcome.latest().to_string(),
                "update_available": outcome.update_available(),
            });
            println!("{json}");
        }
        "text" => {
            println!("Current version: {}", outcome.current());
            println!("Latest version:  {}", outcome.latest());
            if outcome.update_available() {
                println!(
                    "Update available: {} (run: sudo adarga update)",
                    outcome.latest()
                );
            } else {
                println!("Up to date.");
            }
        }
        other => return Err(anyhow!("unknown format `{other}` (expected text or json)")),
    }
    Ok(())
}

#[cfg(test)]
mod tests;
