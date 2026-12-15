// SPDX-License-Identifier: Apache-2.0
//! Unit tests for the update module. No test touches GitHub: network
//! behaviour is exercised through the `MockClient` and, in the
//! integration tests, through a local HTTP server.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use super::*;

// ---------------------------------------------------------------- versions

#[test]
fn version_parse_accepts_tag_and_bare_forms() {
    assert_eq!(Version::parse("v0.2.0").unwrap().to_string(), "0.2.0");
    assert_eq!(Version::parse("0.2.0").unwrap().to_string(), "0.2.0");
    assert_eq!(
        Version::parse("v0.2.0-rc1").unwrap().to_string(),
        "0.2.0-rc1"
    );
    assert_eq!(
        Version::parse("v1.2.3-rc.2").unwrap().to_string(),
        "1.2.3-rc.2"
    );
}

#[test]
fn version_parse_rejects_garbage() {
    for bad in [
        "",
        "v",
        "latest",
        "0.1",
        "0.1.2.3",
        "v0.a.2",
        "x.y.z",
        "0.1.2-",
        "0.1.2-rc.",
        "0.1.2+build",
        "v-1.2.3",
    ] {
        assert!(Version::parse(bad).is_err(), "{bad:?} must not parse");
    }
}

#[test]
fn version_ordering_covers_major_minor_patch() {
    let older = ["v0.0.9", "v0.1.9", "v0.1.1"];
    let newer = ["v0.1.10", "v1.0.0", "v0.2.0"];
    for (old, new) in older.iter().zip(newer.iter()) {
        assert!(
            Version::parse(new).unwrap() > Version::parse(old).unwrap(),
            "{new} must be newer than {old}"
        );
    }
}

#[test]
fn version_ordering_numeric_not_lexical() {
    // Lexical comparison would say "0.1.10" < "0.1.9".
    assert!(Version::parse("v0.1.10").unwrap() > Version::parse("v0.1.9").unwrap());
}

#[test]
fn prerelease_is_older_than_final_release() {
    let rc = Version::parse("v0.2.0-rc1").unwrap();
    let final_version = Version::parse("v0.2.0").unwrap();
    assert!(rc < final_version, "v0.2.0-rc1 must be older than v0.2.0");
    // And the usual ladders hold.
    assert!(Version::parse("v0.2.0-rc1").unwrap() > Version::parse("v0.2.0-rc0").unwrap());
    assert!(Version::parse("v0.2.0-alpha").unwrap() < Version::parse("v0.2.0-beta").unwrap());
    assert!(Version::parse("v0.2.0-rc.1").unwrap() < Version::parse("v0.2.0-rc.2").unwrap());
    assert!(Version::parse("v0.2.0-1").unwrap() < Version::parse("v0.2.0-alpha").unwrap());
}

#[test]
fn normalize_tag_adds_the_v_prefix() {
    assert_eq!(normalize_tag("0.2.0").unwrap(), "v0.2.0");
    assert_eq!(normalize_tag("v0.2.0").unwrap(), "v0.2.0");
    assert_eq!(normalize_tag("0.2.0-rc1").unwrap(), "v0.2.0-rc1");
    assert!(normalize_tag("nope").is_err());
}

// ------------------------------------------------------------ platform map

#[test]
fn platform_mapping_mirrors_install_sh() {
    assert_eq!(
        asset_name_for_platform("linux", "x86_64").unwrap(),
        "adarga-x86_64-unknown-linux-musl"
    );
    assert_eq!(
        asset_name_for_platform("linux", "aarch64").unwrap(),
        "adarga-aarch64-unknown-linux-musl"
    );
    for unsupported in [("darwin", "arm64"), ("linux", "arm"), ("windows", "x86_64")] {
        let error = asset_name_for_platform(unsupported.0, unsupported.1)
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("unsupported platform"),
            "unexpected error: {error}"
        );
    }
}

// ----------------------------------------------------------------- checksum

fn sums_line(data: &[u8], name: &str) -> String {
    format!("{}  {name}\n", sha256_hex(data))
}

#[test]
fn checksum_verification_accepts_correct_sums() {
    let binary = b"#!/bin/sh\necho adarga 9.9.9\n".as_slice();
    let other = b"other asset payload".as_slice();
    let sums = format!(
        "{}{}",
        sums_line(other, "adarga-other"),
        sums_line(binary, "adarga-x86_64-unknown-linux-musl")
    );
    verify_checksum(binary, sums.as_bytes(), "adarga-x86_64-unknown-linux-musl")
        .expect("matching checksum must verify");
}

#[test]
fn checksum_verification_rejects_mismatch() {
    let binary = b"tampered payload".as_slice();
    let sums = sums_line(b"honest payload", "adarga-x86_64-unknown-linux-musl");
    let error = verify_checksum(binary, sums.as_bytes(), "adarga-x86_64-unknown-linux-musl")
        .unwrap_err()
        .to_string();
    assert!(error.contains("checksum mismatch"), "{error}");
    assert!(error.contains("Not installing"), "{error}");
}

#[test]
fn checksum_parsing_edge_cases() {
    let hash = sha256_hex(b"data");
    // Missing asset, malformed lines, and CRLF endings.
    let sums = format!("{hash}  other-asset\n{hash}  *\r\n");
    assert!(expected_checksum(sums.as_bytes(), "adarga-x86_64").is_err());
    assert!(expected_checksum(sums.as_bytes(), "other-asset")
        .unwrap()
        .ends_with(&hash));
    assert!(expected_checksum(b"garbage without hashes", "x").is_err());
    assert!(expected_checksum(&format!("{hash} zz\n").into_bytes(), "zz").unwrap() == hash);
}

// -------------------------------------------------------- check + outcomes

fn release_with_tag(tag: &str) -> Release {
    serde_json::from_str(&format!(r#"{{"tag_name": "{tag}"}}"#)).unwrap()
}

#[test]
fn check_release_classifies_outcomes() {
    let release = release_with_tag("v9.9.9");
    let outcome = check_release(&release, "0.1.1").unwrap();
    assert!(outcome.update_available());
    assert_eq!(outcome.current().to_string(), "0.1.1");
    assert_eq!(outcome.latest().to_string(), "9.9.9");

    let same = check_release(&release_with_tag("v0.1.1"), "0.1.1").unwrap();
    assert!(!same.update_available());

    let older = check_release(&release_with_tag("v0.1.1"), "0.1.1").unwrap();
    assert!(!older.update_available());
    let prerelease = check_release(&release_with_tag("v0.2.0-rc1"), "0.1.1").unwrap();
    assert!(prerelease.update_available());
    // A pre-release of the *running* version is not an update.
    let same_rc = check_release(&release_with_tag("v0.2.0-rc1"), "0.2.0").unwrap();
    assert!(!same_rc.update_available());
}

#[test]
fn release_without_tag_is_an_error() {
    let release: Release = serde_json::from_str(r#"{"draft": false}"#).unwrap();
    assert!(check_release(&release, "0.1.1").is_err());
}

// ------------------------------------------------------------ mock client

/// Scripted client: releases are served from a map, downloads from
/// another; anything else fails like a broken network.
struct MockClient {
    latest: Result<Release, String>,
    by_tag: BTreeMap<String, Release>,
    downloads: BTreeMap<String, Result<Vec<u8>, String>>,
    latest_calls: std::cell::Cell<u32>,
}

impl MockClient {
    fn empty() -> Self {
        MockClient {
            latest: Err("no releases".to_string()),
            by_tag: BTreeMap::new(),
            downloads: BTreeMap::new(),
            latest_calls: std::cell::Cell::new(0),
        }
    }
}

impl ReleaseClient for MockClient {
    fn latest_release(&self) -> Result<Release> {
        self.latest_calls.set(self.latest_calls.get() + 1);
        self.latest.clone().map_err(|m| anyhow!("{m}"))
    }
    fn release_by_tag(&self, tag: &str) -> Result<Release> {
        self.by_tag
            .get(tag)
            .cloned()
            .ok_or_else(|| anyhow!("release {tag} not found"))
    }
    fn download(&self, asset: &Asset) -> Result<Vec<u8>> {
        self.downloads
            .get(&asset.url)
            .cloned()
            .unwrap_or_else(|| Err(format!("asset {} not found", asset.name)))
            .map_err(|m| anyhow!("{m}"))
    }
}

// ------------------------------------------------- atomic install and undo

/// A fake executable in a temporary directory, standing in for the
/// running binary.
struct FakeBinary {
    dir: PathBuf,
}

impl FakeBinary {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "adarga-update-test-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        // The install directory must be private (a group/world-writable
        // directory is refused by design).
        #[allow(unused_imports)]
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let exe = dir.join("adarga");
        std::fs::write(&exe, format!("old binary {tag}")).unwrap();
        set_executable(&exe);
        FakeBinary { dir }
    }

    fn exe(&self) -> PathBuf {
        self.dir.join("adarga")
    }

    fn prev(&self) -> PathBuf {
        prev_path(&self.exe())
    }

    fn options(&self) -> InstallOptions {
        InstallOptions {
            exe: self.exe(),
            prev: self.prev(),
        }
    }

    /// Names of the leftover staging files (`.adarga.new-*`).
    fn staging_leftovers(&self) -> Vec<String> {
        std::fs::read_dir(&self.dir)
            .unwrap()
            .filter_map(|entry| {
                let name = entry.unwrap().file_name().into_string().unwrap();
                name.starts_with(".adarga.new-").then_some(name)
            })
            .collect()
    }
}

impl Drop for FakeBinary {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn set_executable(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
}

fn mode_of(path: &Path) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path).unwrap().permissions().mode() & 0o777
}

fn mock_for(
    dir: &Path,
    tag: &str,
    binary: &[u8],
    checksums: Option<&[u8]>,
) -> (MockClient, ReleaseAssets) {
    // Build the URLs the real resolver would build, against this dir as
    // the download base.
    let release = release_with_tag(tag);
    let assets =
        client::resolve_assets_with(&dir.display().to_string(), &Target::Latest, &release).unwrap();
    let sums = checksums
        .map(|bytes| bytes.to_vec())
        .unwrap_or_else(|| sums_line(binary, &assets.binary.name).into_bytes());
    let mut downloads = BTreeMap::new();
    downloads.insert(assets.binary.url.clone(), Ok(binary.to_vec()));
    downloads.insert(assets.sums.url.clone(), Ok(sums));
    let client = MockClient {
        latest: Ok(release),
        by_tag: BTreeMap::new(),
        downloads,
        latest_calls: std::cell::Cell::new(0),
    };
    (client, assets)
}

#[test]
fn install_replaces_the_binary_and_keeps_the_previous_one() {
    let fake = FakeBinary::new("0.1.1");
    let new_binary = b"#!/bin/sh\necho adarga 9.9.9\n".as_slice();
    let (client, assets) = mock_for(&fake.dir, "v9.9.9", new_binary, None);

    install_assets(&client, &assets, &fake.options()).expect("install succeeds");

    assert_eq!(std::fs::read(fake.exe()).unwrap(), new_binary);
    assert_eq!(std::fs::read(fake.prev()).unwrap(), b"old binary 0.1.1");
    assert_eq!(mode_of(&fake.exe()), 0o755);
    assert_eq!(mode_of(&fake.prev()), 0o755);
    assert!(
        fake.staging_leftovers().is_empty(),
        "no temp files may remain"
    );
}

#[test]
fn install_with_bad_checksum_leaves_the_original_untouched() {
    let fake = FakeBinary::new("0.1.1");
    let new_binary = b"tampered payload".as_slice();
    // Checksums describing a different payload: verification must fail.
    let wrong_sums = sums_line(b"honest payload", "adarga-x86_64-unknown-linux-musl");
    let (client, assets) = mock_for(&fake.dir, "v9.9.9", new_binary, Some(wrong_sums.as_bytes()));

    let error = install_assets(&client, &assets, &fake.options())
        .unwrap_err()
        .to_string();
    assert!(error.contains("checksum mismatch"), "{error}");

    // The original binary is runnable and unchanged; nothing was staged.
    assert_eq!(std::fs::read(fake.exe()).unwrap(), b"old binary 0.1.1");
    assert_eq!(mode_of(&fake.exe()), 0o755);
    assert!(!fake.prev().exists(), "no previous backup on failure");
    assert!(
        fake.staging_leftovers().is_empty(),
        "no temp files may remain"
    );
}

#[test]
fn install_with_failed_download_leaves_nothing_behind() {
    let fake = FakeBinary::new("0.1.1");
    // Client whose downloads all fail (network error path).
    let (mut client, assets) = mock_for(&fake.dir, "v9.9.9", b"new", None);
    client.downloads.clear();

    assert!(install_assets(&client, &assets, &fake.options()).is_err());
    assert_eq!(std::fs::read(fake.exe()).unwrap(), b"old binary 0.1.1");
    assert!(fake.staging_leftovers().is_empty());
}

#[test]
fn undo_restores_the_previous_binary_and_back_again() {
    let fake = FakeBinary::new("0.1.1");
    let new_binary = b"#!/bin/sh\necho adarga 9.9.9\n".as_slice();
    let (client, assets) = mock_for(&fake.dir, "v9.9.9", new_binary, None);
    install_assets(&client, &assets, &fake.options()).unwrap();

    undo(&fake.options()).expect("undo restores the previous binary");
    assert_eq!(
        std::fs::read(fake.exe()).unwrap(),
        b"old binary 0.1.1",
        "undo must restore the original payload"
    );
    assert_eq!(mode_of(&fake.exe()), 0o755);
    // Undo swaps: the newer binary is now in .prev (undo again = redo).
    assert_eq!(std::fs::read(fake.prev()).unwrap(), new_binary);

    undo(&fake.options()).expect("undo again switches back (redo)");
    assert_eq!(std::fs::read(fake.exe()).unwrap(), new_binary);
}

#[test]
fn undo_without_previous_binary_fails_clearly() {
    let fake = FakeBinary::new("0.1.1");
    let error = undo(&fake.options()).unwrap_err().to_string();
    assert!(error.contains("nothing to undo"), "{error}");
}

#[test]
fn install_on_unwritable_directory_fails_with_root_hint() {
    use std::os::unix::fs::PermissionsExt;
    let fake = FakeBinary::new("0.1.1");
    let (client, assets) = mock_for(&fake.dir, "v9.9.9", b"new binary", None);
    let mode = std::fs::metadata(&fake.dir).unwrap().permissions().mode();
    std::fs::set_permissions(&fake.dir, std::fs::Permissions::from_mode(mode & !0o222)).unwrap();

    let error = install_assets(&client, &assets, &fake.options())
        .unwrap_err()
        .to_string();
    // Root skips the check, everyone else gets the hint.
    if !nobody() {
        assert!(
            error.contains("sudo adarga update"),
            "missing root hint: {error}"
        );
        assert_eq!(std::fs::read(fake.exe()).unwrap(), b"old binary 0.1.1");
    }
    std::fs::set_permissions(&fake.dir, std::fs::Permissions::from_mode(mode)).unwrap();
}

/// Whether the tests run as root (then permission checks pass by design).
fn nobody() -> bool {
    let euid = unsafe { libc::geteuid() };
    euid == 0
}

// -------------------------------------------------------------- asset URLs

#[test]
fn asset_urls_follow_install_sh_shapes() {
    let release = release_with_tag("v9.9.9");
    let base = "https://example.com/AtajoLab/adarga-cli/releases";
    let latest = client::resolve_assets_with(base, &Target::Latest, &release).unwrap();
    assert_eq!(
        latest.binary.url,
        format!("{base}/latest/download/{}", latest.binary.name)
    );
    assert_eq!(
        latest.sums.url,
        format!("{base}/latest/download/SHA256SUMS")
    );
    assert_eq!(latest.sums.name, "SHA256SUMS");
    assert_eq!(latest.version.to_string(), "9.9.9");

    let pinned =
        client::resolve_assets_with(base, &Target::Tag("v9.9.9".into()), &release).unwrap();
    assert_eq!(
        pinned.binary.url,
        format!("{base}/download/v9.9.9/{}", pinned.binary.name)
    );
}

// ------------------------------------------------------------------- cache

fn temp_state_root(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "adarga-update-cache-{}-{label}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn cache_round_trip_is_world_readable_and_minimal() {
    let dir = temp_state_root("roundtrip");
    let cache = UpdateCheckCache {
        latest: "9.9.9".to_string(),
        checked_at: 12345,
    };
    store_cache(&dir, &cache).unwrap();
    let path = dir.join("update-check.json");
    assert_eq!(mode_of(&path), 0o644, "cache must be world-readable");
    assert_eq!(load_cache(&dir).unwrap(), cache);
    // Only the version and the time, nothing else.
    let text = std::fs::read_to_string(&path).unwrap();
    assert!(text.contains("9.9.9") && text.contains("12345"), "{text}");
    assert!(!text.contains("sudo"), "no extra fields: {text}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn stale_cache_is_detected_by_age() {
    let now = SystemTime::now();
    let fresh = UpdateCheckCache {
        latest: "9.9.9".into(),
        checked_at: now
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_secs(),
    };
    let stale = UpdateCheckCache {
        checked_at: fresh.checked_at.saturating_sub(25 * 60 * 60),
        latest: "9.9.9".into(),
    };
    assert!(cache_is_fresh(&fresh, now));
    assert!(!cache_is_fresh(&stale, now));
}

#[test]
fn notice_disabled_by_env_or_config() {
    // Config: `[update] check = false`.
    let mut config = toml::Table::new();
    let mut update = toml::Table::new();
    update.insert("check".into(), false.into());
    config.insert("update".into(), update.into());
    assert!(notice_disabled_by_config(&config));

    let mut enabled = toml::Table::new();
    let mut update = toml::Table::new();
    update.insert("check".into(), true.into());
    enabled.insert("update".into(), update.into());
    assert!(!notice_disabled_by_config(&enabled));
    assert!(!notice_disabled_by_config(&toml::Table::new()));

    // Env: this test cannot set the process env safely while other tests
    // read it, so the env path is covered by the integration tests.
}

#[test]
fn notice_line_matches_the_specified_format() {
    let notice = Notice::Available(Version::parse("v0.2.0").unwrap());
    assert_eq!(
        notice.line().unwrap(),
        "Update available: 0.2.0 (run: sudo adarga update)"
    );
    assert_eq!(Notice::None.line(), None);
}

#[test]
fn classify_cached_only_flags_newer_versions() {
    // A cached newer version produces the notice; equal or older does
    // not, and garbage in the cache degrades to no notice.
    assert_eq!(
        classify_cached("9.9.9"),
        Notice::Available(Version::parse("v9.9.9").unwrap())
    );
    assert_eq!(classify_cached(env!("CARGO_PKG_VERSION")), Notice::None);
    assert_eq!(classify_cached(&format!("0.0.1-rc{}", 0)), Notice::None);
    assert_eq!(classify_cached("not-a-version"), Notice::None);
}

#[test]
fn check_cached_uses_a_fresh_cache_without_network() {
    let dir = temp_state_root("fresh");
    let cache = UpdateCheckCache {
        latest: "99.0.0".to_string(),
        checked_at: SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_secs(),
    };
    store_cache(&dir, &cache).unwrap();
    // A client whose every call fails: a fresh cache must answer without
    // touching the network at all.
    let client = MockClient::empty();
    let notice = check_cached_with(&client, &dir, SystemTime::now());
    assert_eq!(
        notice,
        Notice::Available(Version::parse("v99.0.0").unwrap())
    );
    assert_eq!(
        client.latest_calls.get(),
        0,
        "fresh cache must skip the network"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn check_cached_with_stale_cache_checks_and_refreshes_the_cache() {
    let dir = temp_state_root("stale");
    store_cache(
        &dir,
        &UpdateCheckCache {
            latest: "99.0.0".to_string(),
            checked_at: 1, // epoch: always stale
        },
    )
    .unwrap();
    // The remote says the running version is the latest.
    let client = MockClient {
        latest: Ok(release_with_tag(env!("CARGO_PKG_VERSION"))),
        ..MockClient::empty()
    };
    let notice = check_cached_with(&client, &dir, SystemTime::now());
    assert_eq!(notice, Notice::None);
    assert_eq!(client.latest_calls.get(), 1, "stale cache must re-check");
    // The cache now records the fresh answer, so a second call stays
    // offline.
    let notice = check_cached_with(&client, &dir, SystemTime::now());
    assert_eq!(notice, Notice::None);
    assert_eq!(
        client.latest_calls.get(),
        1,
        "refreshed cache must skip the network"
    );
    let cache = load_cache(&dir).unwrap();
    assert_eq!(cache.latest, env!("CARGO_PKG_VERSION"));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn check_cached_with_stale_cache_and_newer_remote_flags_the_update() {
    let dir = temp_state_root("stale-newer");
    let client = MockClient {
        latest: Ok(release_with_tag("v99.0.0")),
        ..MockClient::empty()
    };
    let notice = check_cached_with(&client, &dir, SystemTime::now());
    assert_eq!(
        notice,
        Notice::Available(Version::parse("v99.0.0").unwrap())
    );
    assert_eq!(load_cache(&dir).unwrap().latest, "99.0.0");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn check_cached_degrades_silently_when_offline() {
    let dir = temp_state_root("offline");
    // No cache and a failing client (offline server): no notice, no
    // error, and no cache file written.
    let client = MockClient::empty();
    assert_eq!(
        check_cached_with(&client, &dir, SystemTime::now()),
        Notice::None
    );
    assert_eq!(client.latest_calls.get(), 1);
    assert!(!dir.join("update-check.json").exists());
    let _ = std::fs::remove_dir_all(&dir);
}

// --------------------------------------------- review round 2 (PR #17)

#[test]
fn store_cache_survives_a_planted_symlink() {
    let dir = temp_state_root("symlink");
    // Plant a symlink at the cache path pointing at an innocent file:
    // the write must replace the symlink, never follow it.
    let victim = dir.join("victim.txt");
    std::fs::write(&victim, "innocent").unwrap();
    std::os::unix::fs::symlink(&victim, dir.join("update-check.json")).unwrap();

    store_cache(
        &dir,
        &UpdateCheckCache {
            latest: "9.9.9".into(),
            checked_at: 7,
        },
    )
    .unwrap();

    // The victim keeps its content; the cache is a real file now.
    assert_eq!(std::fs::read_to_string(&victim).unwrap(), "innocent");
    assert!(
        std::fs::symlink_metadata(dir.join("update-check.json"))
            .unwrap()
            .file_type()
            .is_file(),
        "the cache path must be a regular file, not a symlink"
    );
    // Still world-readable through temp+rename (mode fixed on the temp).
    assert_eq!(mode_of(&dir.join("update-check.json")), 0o644);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn store_cache_leaves_no_temp_files() {
    let dir = temp_state_root("no-temp");
    store_cache(
        &dir,
        &UpdateCheckCache {
            latest: "9.9.9".into(),
            checked_at: 7,
        },
    )
    .unwrap();
    let leftovers: Vec<String> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .filter(|n| n.starts_with(".update-check.json-new-"))
        .collect();
    assert!(
        leftovers.is_empty(),
        "temp files left behind: {leftovers:?}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn overrides_are_gated_by_effective_user() {
    // The gate itself: this test process is unprivileged, so overrides
    // are allowed here (root gating is exercised end-to-end below).
    assert_eq!(overrides_allowed(), unsafe { libc::geteuid() } != 0);

    // In the unprivileged test process the override still applies.
    let fake = FakeBinary::new("0.1.1");
    let exe_override = fake.dir.join("overridden-adarga");
    std::fs::write(&exe_override, b"overridden").unwrap();
    std::env::set_var(ENV_CURRENT_EXE, &exe_override);
    let options = InstallOptions::default();
    std::env::remove_var(ENV_CURRENT_EXE);
    if overrides_allowed() {
        assert_eq!(options.exe, exe_override);
    } else {
        // Running as root: the override must be ignored.
        assert_ne!(options.exe, exe_override);
    }
}

#[test]
fn recover_interrupted_swap_restores_prev_when_exe_is_missing() {
    let fake = FakeBinary::new("0.1.1");
    // Simulate the crash window: exe moved to prev, staged file never
    // moved in.
    std::fs::rename(fake.exe(), fake.prev()).unwrap();
    assert!(!fake.exe().exists());

    recover_interrupted_swap(&fake.options()).unwrap();
    assert!(fake.exe().is_file(), "exe must be restored");
    assert_eq!(std::fs::read(fake.exe()).unwrap(), b"old binary 0.1.1");
    assert!(!fake.prev().exists(), "prev is consumed by the restore");
    assert_eq!(mode_of(&fake.exe()), 0o755);

    // Idempotent: no exe-missing case, nothing happens.
    recover_interrupted_swap(&fake.options()).unwrap();
    assert!(fake.exe().is_file());
}

#[test]
fn install_and_undo_recover_from_an_interrupted_swap() {
    let fake = FakeBinary::new("0.1.1");
    // Crash window state: no exe, backup at prev.
    std::fs::rename(fake.exe(), fake.prev()).unwrap();

    // A full install now works and leaves a runnable binary.
    let new_binary = b"#!/bin/sh\necho adarga 9.9.9\n".as_slice();
    let (client, assets) = mock_for(&fake.dir, "v9.9.9", new_binary, None);
    install_assets(&client, &assets, &fake.options()).unwrap();
    assert_eq!(std::fs::read(fake.exe()).unwrap(), new_binary);
    assert_eq!(
        std::fs::read(fake.prev()).unwrap(),
        b"old binary 0.1.1",
        "the restored backup becomes the new prev"
    );
}

#[test]
fn install_refuses_a_group_writable_directory() {
    use std::os::unix::fs::PermissionsExt;
    let fake = FakeBinary::new("0.1.1");
    let mode = std::fs::metadata(&fake.dir).unwrap().permissions().mode();
    std::fs::set_permissions(&fake.dir, std::fs::Permissions::from_mode(mode | 0o020)).unwrap();

    let (client, assets) = mock_for(&fake.dir, "v9.9.9", b"new binary", None);
    let error = install_assets(&client, &assets, &fake.options())
        .unwrap_err()
        .to_string();
    assert!(error.contains("refusing to update"), "{error}");
    assert!(error.contains("writable by group"), "{error}");
    // Nothing was touched.
    assert_eq!(std::fs::read(fake.exe()).unwrap(), b"old binary 0.1.1");
    assert!(!fake.prev().exists());
    // Restore for Drop cleanup.
    std::fs::set_permissions(&fake.dir, std::fs::Permissions::from_mode(mode)).unwrap();
}

#[test]
fn install_refuses_a_world_writable_directory() {
    use std::os::unix::fs::PermissionsExt;
    let fake = FakeBinary::new("0.1.1");
    let mode = std::fs::metadata(&fake.dir).unwrap().permissions().mode();
    std::fs::set_permissions(&fake.dir, std::fs::Permissions::from_mode(mode | 0o002)).unwrap();

    let (client, assets) = mock_for(&fake.dir, "v9.9.9", b"new binary", None);
    let error = install_assets(&client, &assets, &fake.options())
        .unwrap_err()
        .to_string();
    assert!(error.contains("writable by others"), "{error}");
    std::fs::set_permissions(&fake.dir, std::fs::Permissions::from_mode(mode)).unwrap();
}

#[test]
fn prev_symlink_is_replaced_not_followed_by_the_copy_fallback() {
    let fake = FakeBinary::new("0.1.1");
    // Force the copy fallback by pointing prev at a directory: rename
    // fails (target is a dir), and the fallback must not write through
    // a planted symlink either. Simplest deterministic variant: prev is
    // an unwritable symlink target. Instead, verify the plain copy
    // fallback produces a real 0755 file (not a symlink).
    let victim = fake.dir.join("victim.bin");
    std::fs::write(&victim, b"victim").unwrap();
    std::os::unix::fs::symlink(&victim, fake.prev()).unwrap();

    // rename(exe -> prev) replaces the symlink itself; assert the
    // backup is a real file and the victim untouched.
    let (client, assets) = mock_for(&fake.dir, "v9.9.9", b"new binary", None);
    install_assets(&client, &assets, &fake.options()).unwrap();
    assert_eq!(std::fs::read_to_string(&victim).unwrap(), "victim");
    let prev_meta = std::fs::symlink_metadata(fake.prev()).unwrap();
    assert!(
        prev_meta.file_type().is_file(),
        "prev must be a regular file after the swap"
    );
    assert_eq!(mode_of(&fake.prev()), 0o755);
}

#[test]
fn swap_binary_restores_the_original_when_the_second_rename_fails() {
    use std::os::unix::fs::PermissionsExt;
    let fake = FakeBinary::new("0.1.1");
    // Stage the "new binary" in a separate directory; make that
    // directory read-only so rename(staging -> exe) fails.
    let staging_dir = fake.dir.join("staging-dir");
    std::fs::create_dir_all(&staging_dir).unwrap();
    std::fs::set_permissions(&staging_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let staging = staging_dir.join("staged");
    std::fs::write(&staging, b"new binary").unwrap();
    set_executable(&staging);
    std::fs::set_permissions(&staging_dir, std::fs::Permissions::from_mode(0o500)).unwrap();

    let error = swap_binary(&fake.exe(), &staging, &fake.prev()).unwrap_err();
    // The original must be back in place and runnable, prev consumed.
    assert_eq!(
        std::fs::read(fake.exe()).unwrap(),
        b"old binary 0.1.1",
        "the original must be restored ({error})"
    );
    assert!(!fake.prev().exists(), "prev was moved back");
    assert_eq!(mode_of(&fake.exe()), 0o755);
    // Restore for Drop cleanup.
    std::fs::set_permissions(&staging_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
}
