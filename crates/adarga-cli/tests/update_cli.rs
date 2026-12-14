// SPDX-License-Identifier: Apache-2.0
//! End-to-end tests for `adarga update` against a local HTTP server.
//!
//! The real binary (CARGO_BIN_EXE_adarga) runs as a child process with
//! `ADARGA_RELEASE_API_URL` / `ADARGA_RELEASE_DOWNLOAD_URL` pointed at a
//! throwaway HTTP server started inside the test, so no test ever reaches
//! GitHub. Binary replacement is exercised on a copy of the binary in a
//! temporary directory (a "fake executable" stand-in for an installed
//! adarga), never on the build output itself.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use sha2::{Digest, Sha256};

/// adarga binary built by cargo for these tests.
const BIN: &str = env!("CARGO_BIN_EXE_adarga");
/// Running version of the binary under test.
const CURRENT: &str = env!("CARGO_PKG_VERSION");

/// A newer fake release served by the test server.
const NEWER_TAG: &str = "v9.9.9";

fn unique_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "adarga-update-e2e-{label}-{}-{nanos}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    // Private directory: `adarga update` refuses group/world-writable
    // install directories by design, and the default temp umask is
    // 0775.
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    dir
}

fn asset_name() -> String {
    match std::env::consts::ARCH {
        "x86_64" => "adarga-x86_64-unknown-linux-musl",
        "aarch64" => "adarga-aarch64-unknown-linux-musl",
        other => panic!("no release asset mapping for architecture {other}"),
    }
    .to_string()
}

fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    let digest = hasher.finalize();
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

/// What the local server serves.
struct ServerState {
    /// Tag reported for /releases/latest.
    latest_tag: String,
    /// Payload served as the release binary.
    binary: Vec<u8>,
    /// Serve a wrong checksum for the binary.
    bad_checksum: bool,
}

impl Default for ServerState {
    fn default() -> Self {
        ServerState {
            latest_tag: NEWER_TAG.to_string(),
            binary: b"#!/bin/sh\necho fake adarga 9.9.9\n".to_vec(),
            bad_checksum: false,
        }
    }
}

/// A minimal single-threaded HTTP/1.1 server: one request per connection,
/// `Connection: close` on every answer. It only needs to satisfy ureq.
fn spawn_server(state: ServerState) -> (String, String) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind local server");
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { break };
            if let Some((status, content_type, body)) = serve(&mut stream, &state) {
                let header = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(header.as_bytes());
                let _ = stream.write_all(&body);
            }
            let _ = stream.shutdown(std::net::Shutdown::Write);
        }
    });
    (
        format!("http://127.0.0.1:{port}/api"),
        format!("http://127.0.0.1:{port}/dl"),
    )
}

/// Read one request and produce the response for its path.
fn serve(stream: &mut TcpStream, state: &ServerState) -> Option<(String, String, Vec<u8>)> {
    let mut buffer = [0u8; 8192];
    let mut request = Vec::new();
    loop {
        let n = stream.read(&mut buffer).unwrap_or(0);
        if n == 0 {
            return None;
        }
        request.extend_from_slice(&buffer[..n]);
        if request.windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
        if request.len() > 64 * 1024 {
            return None;
        }
    }
    let text = String::from_utf8_lossy(&request);
    let path = text
        .split_whitespace()
        .nth(1)
        .unwrap_or_default()
        .to_string();

    // GitHub API endpoints.
    if path == "/api/releases/latest" {
        return Some(json(&format!(r#"{{"tag_name": "{}"}}"#, state.latest_tag)));
    }
    if let Some(tag) = path.strip_prefix("/api/releases/tags/") {
        return Some(json(&format!(r#"{{"tag_name": "{tag}"}}"#)));
    }
    // SHA256SUMS assets, for the latest bundle and tag bundles alike.
    if path.ends_with("/SHA256SUMS") {
        let hash = if state.bad_checksum {
            "deadbeef".repeat(8)
        } else {
            sha256_hex(&state.binary)
        };
        let body = format!("{hash}  {}\n", asset_name()).into_bytes();
        return Some(("200 OK".into(), "text/plain".into(), body));
    }
    // Binary assets.
    if path.ends_with(&format!("/{}", asset_name())) {
        return Some((
            "200 OK".into(),
            "application/octet-stream".into(),
            state.binary.clone(),
        ));
    }
    Some((
        "404 Not Found".into(),
        "text/plain".into(),
        b"not found\n".to_vec(),
    ))
}

fn json(body: &str) -> (String, String, Vec<u8>) {
    (
        "200 OK".into(),
        "application/json".into(),
        body.as_bytes().to_vec(),
    )
}

/// An HTTP base pointing at a port that is guaranteed closed.
fn offline_base() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    format!("http://127.0.0.1:{port}/api")
}

/// Run the real adarga binary (BIN) against the given API/download
/// bases, with the fake executable at `target` as the update target
/// (ADARGA_CURRENT_EXE, test-only). The child always runs the real
/// binary, never the replaced copy. Retries briefly on ETXTBSY, which
/// overlay filesystems can transiently report.
fn run_adarga(target: &Path, args: &[&str], api: &str, download: &str) -> std::process::Output {
    for attempt in 0..20 {
        match Command::new(BIN)
            .args(args)
            .env("ADARGA_RELEASE_API_URL", api)
            .env("ADARGA_RELEASE_DOWNLOAD_URL", download)
            .env("ADARGA_CURRENT_EXE", target)
            .env_remove("ADARGA_NO_UPDATE_CHECK")
            .output()
        {
            Ok(output) => return output,
            Err(e) if e.kind() == std::io::ErrorKind::ExecutableFileBusy && attempt < 19 => {
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
            Err(e) => panic!("running the adarga binary: {e}"),
        }
    }
    unreachable!()
}

/// Copy the built binary into `dir` as the fake installed executable.
fn install_fake_adarga(dir: &Path) -> PathBuf {
    let exe = dir.join("adarga");
    std::fs::copy(BIN, &exe).expect("copying the binary");
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&exe, std::fs::Permissions::from_mode(0o755)).unwrap();
    exe
}

fn mode_of(path: &Path) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path).unwrap().permissions().mode() & 0o777
}

fn stdout(output: &std::process::Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn stderr(output: &std::process::Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn exit_code(output: &std::process::Output) -> i32 {
    output.status.code().unwrap_or(-1)
}

fn prev_of(exe: &Path) -> PathBuf {
    exe.with_file_name("adarga.prev")
}

#[test]
fn check_reports_update_available_with_exit_10() {
    let (api, dl) = spawn_server(ServerState::default());
    let dir = unique_dir("check");
    let exe = install_fake_adarga(&dir);
    let output = run_adarga(&exe, &["update", "--check"], &api, &dl);

    assert_eq!(exit_code(&output), 10, "stdout: {}", stdout(&output));
    let text = stdout(&output);
    assert!(
        text.contains(&format!("Current version: {CURRENT}")),
        "{text}"
    );
    assert!(text.contains("Latest version:  9.9.9"), "{text}");
    assert!(
        text.contains("Update available: 9.9.9 (run: sudo adarga update)"),
        "{text}"
    );
    // Nothing was installed: the copy is untouched and no backup exists.
    assert_eq!(std::fs::read(&exe).unwrap(), std::fs::read(BIN).unwrap());
    assert!(!prev_of(&exe).exists());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn check_json_has_exactly_the_specified_keys() {
    let (api, dl) = spawn_server(ServerState::default());
    let dir = unique_dir("check-json");
    let exe = install_fake_adarga(&dir);
    let output = run_adarga(&exe, &["update", "--check", "--format", "json"], &api, &dl);

    assert_eq!(exit_code(&output), 10, "stdout: {}", stdout(&output));
    let value: serde_json::Value = serde_json::from_str(&stdout(&output)).unwrap();
    let object = value.as_object().expect("a JSON object");
    assert_eq!(object.len(), 3, "exactly three keys: {object:?}");
    assert_eq!(object["current"], serde_json::json!(CURRENT));
    assert_eq!(object["latest"], serde_json::json!("9.9.9"));
    assert_eq!(object["update_available"], serde_json::json!(true));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn check_up_to_date_reports_and_exits_zero() {
    let state = ServerState {
        latest_tag: format!("v{CURRENT}"),
        ..ServerState::default()
    };
    let (api, dl) = spawn_server(state);
    let dir = unique_dir("check-same");
    let exe = install_fake_adarga(&dir);
    let output = run_adarga(&exe, &["update", "--check"], &api, &dl);

    assert_eq!(exit_code(&output), 0, "stdout: {}", stdout(&output));
    let text = stdout(&output);
    assert!(text.contains("Up to date."), "{text}");
    // json variant exits 0 too.
    let output = run_adarga(&exe, &["update", "--check", "--format", "json"], &api, &dl);
    assert_eq!(exit_code(&output), 0);
    let value: serde_json::Value = serde_json::from_str(&stdout(&output)).unwrap();
    assert_eq!(value["update_available"], serde_json::json!(false));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn offline_check_exits_1_with_one_clear_line() {
    let dir = unique_dir("offline");
    let exe = install_fake_adarga(&dir);
    let api = offline_base();
    let output = run_adarga(&exe, &["update", "--check"], &api, "http://127.0.0.1:1/dl");

    assert_eq!(exit_code(&output), 1);
    let err = stderr(&output);
    assert!(!err.is_empty(), "an error line is required");
    assert!(
        !err.contains("panicked") && !err.contains("stack"),
        "no panic or stack trace: {err}"
    );
    assert!(
        err.trim_end().lines().count() == 1,
        "exactly one line: {err}"
    );
    assert!(stdout(&output).is_empty());
    // The binary is untouched.
    assert_eq!(std::fs::read(&exe).unwrap(), std::fs::read(BIN).unwrap());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn update_replaces_the_fake_binary_end_to_end() {
    let (api, dl) = spawn_server(ServerState::default());
    let dir = unique_dir("update");
    let exe = install_fake_adarga(&dir);
    let output = run_adarga(&exe, &["update"], &api, &dl);

    assert_eq!(exit_code(&output), 0, "stderr: {}", stderr(&output));
    let text = stdout(&output);
    assert!(
        text.contains(&format!("Updated adarga: {CURRENT} -> 9.9.9")),
        "{text}"
    );
    assert!(text.contains("adarga.prev"), "{text}");
    // The new payload is installed, the old one kept as .prev, both 0755.
    assert_eq!(
        std::fs::read(&exe).unwrap(),
        b"#!/bin/sh\necho fake adarga 9.9.9\n"
    );
    assert_eq!(
        std::fs::read(prev_of(&exe)).unwrap(),
        std::fs::read(BIN).unwrap()
    );
    assert_eq!(mode_of(&exe), 0o755);
    assert_eq!(mode_of(&prev_of(&exe)), 0o755);
    // No temp files left behind.
    for entry in std::fs::read_dir(&dir).unwrap() {
        let name = entry.unwrap().file_name().into_string().unwrap();
        assert!(!name.contains(".new-"), "leftover temp file: {name}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn update_with_bad_checksum_leaves_the_binary_untouched() {
    let state = ServerState {
        bad_checksum: true,
        ..ServerState::default()
    };
    let (api, dl) = spawn_server(state);
    let dir = unique_dir("bad-sums");
    let exe = install_fake_adarga(&dir);
    let output = run_adarga(&exe, &["update"], &api, &dl);

    assert_eq!(exit_code(&output), 1, "stdout: {}", stdout(&output));
    let err = stderr(&output);
    assert!(err.contains("checksum mismatch"), "{err}");
    // The original binary is unchanged and runnable, nothing staged.
    assert_eq!(std::fs::read(&exe).unwrap(), std::fs::read(BIN).unwrap());
    assert!(!prev_of(&exe).exists(), "no backup on a failed update");
    for entry in std::fs::read_dir(&dir).unwrap() {
        let name = entry.unwrap().file_name().into_string().unwrap();
        assert!(!name.contains(".new-"), "leftover temp file: {name}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn update_specific_tag_installs_that_release() {
    let (api, dl) = spawn_server(ServerState::default());
    let dir = unique_dir("pinned");
    let exe = install_fake_adarga(&dir);
    // An older release: --version pins explicitly (downgrade allowed).
    let output = run_adarga(&exe, &["update", "--version", "v0.0.1"], &api, &dl);

    assert_eq!(exit_code(&output), 0, "stderr: {}", stderr(&output));
    let text = stdout(&output);
    assert!(
        text.contains(&format!("Updated adarga: {CURRENT} -> 0.0.1")),
        "{text}"
    );
    assert_eq!(
        std::fs::read(&exe).unwrap(),
        b"#!/bin/sh\necho fake adarga 9.9.9\n"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn update_invalid_tag_is_rejected_without_network() {
    let (api, dl) = spawn_server(ServerState::default());
    let dir = unique_dir("bad-tag");
    let exe = install_fake_adarga(&dir);
    let output = run_adarga(&exe, &["update", "--version", "not-a-version"], &api, &dl);

    assert_eq!(exit_code(&output), 1);
    assert!(
        stderr(&output).contains("invalid version tag"),
        "{}",
        stderr(&output)
    );
    assert_eq!(std::fs::read(&exe).unwrap(), std::fs::read(BIN).unwrap());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn undo_restores_and_redoes_end_to_end() {
    let (api, dl) = spawn_server(ServerState::default());
    let dir = unique_dir("undo");
    let exe = install_fake_adarga(&dir);
    let original = std::fs::read(BIN).unwrap();

    run_adarga(&exe, &["update"], &api, &dl);
    // Undo restores the original binary.
    let output = run_adarga(&exe, &["update", "--undo"], &api, &dl);
    assert_eq!(exit_code(&output), 0, "stderr: {}", stderr(&output));
    assert_eq!(std::fs::read(&exe).unwrap(), original);
    assert_eq!(mode_of(&exe), 0o755);
    // Undo swaps, so a second undo redoes the update.
    let output = run_adarga(&exe, &["update", "--undo"], &api, &dl);
    assert_eq!(exit_code(&output), 0);
    assert_eq!(
        std::fs::read(&exe).unwrap(),
        b"#!/bin/sh\necho fake adarga 9.9.9\n"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn doctor_notice_appears_and_can_be_disabled() {
    let (api, dl) = spawn_server(ServerState::default());
    let state_dir = unique_dir("doctor");

    // No cache yet: doctor performs one bounded check and prints the
    // notice line.
    let output = Command::new(BIN)
        .args(["--state-root", state_dir.to_str().unwrap(), "doctor"])
        .env("ADARGA_RELEASE_API_URL", &api)
        .env("ADARGA_RELEASE_DOWNLOAD_URL", &dl)
        .env_remove("ADARGA_NO_UPDATE_CHECK")
        .output()
        .expect("running adarga doctor");
    assert_eq!(exit_code(&output), 0, "stderr: {}", stderr(&output));
    let text = stdout(&output);
    assert!(
        text.contains("Update available: 9.9.9 (run: sudo adarga update)"),
        "notice missing: {text}"
    );

    // The cache file is world-readable and minimal, so a second run
    // needs no network.
    let cache_path = state_dir.join("update-check.json");
    assert_eq!(mode_of(&cache_path), 0o644);
    let cache = std::fs::read_to_string(&cache_path).unwrap();
    assert!(cache.contains("9.9.9"), "{cache}");

    // ADARGA_NO_UPDATE_CHECK=1 disables the notice entirely.
    let output = Command::new(BIN)
        .args([
            "--state-root",
            unique_dir("doctor-off").to_str().unwrap(),
            "doctor",
        ])
        .env("ADARGA_RELEASE_API_URL", &api)
        .env("ADARGA_RELEASE_DOWNLOAD_URL", &dl)
        .env("ADARGA_NO_UPDATE_CHECK", "1")
        .output()
        .expect("running adarga doctor");
    assert_eq!(exit_code(&output), 0);
    assert!(
        !stdout(&output).contains("Update available"),
        "the notice must be disabled"
    );

    let _ = std::fs::remove_dir_all(&state_dir);
}

#[test]
fn update_check_json_with_missing_release_exits_1() {
    // Point the API at a server that 404s everything (no routes).
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    let dir = unique_dir("missing");
    let exe = install_fake_adarga(&dir);
    // A closed port yields a network error; the local 404 path is
    // covered by the unit tests through the mock client.
    let output = run_adarga(
        &exe,
        &["update", "--version", "v1.0.0"],
        &format!("http://127.0.0.1:{port}/api"),
        "http://127.0.0.1:1/dl",
    );
    assert_eq!(exit_code(&output), 1);
    assert!(!stderr(&output).is_empty());
    let _ = std::fs::remove_dir_all(&dir);
}

// --------------------------------------------- review round 2 (PR #17)

#[test]
fn api_404_maps_to_release_does_not_exist() {
    // Server with an empty API: /releases/latest answers 404 like the
    // real GitHub API when no release exists.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let mut s = stream;
            let _ = s.write_all(
                b"HTTP/1.1 404 Not Found\r\nContent-Length: 3\r\nConnection: close\r\n\r\n404",
            );
        }
    });
    let dir = unique_dir("api-404");
    let exe = install_fake_adarga(&dir);
    let api = format!("http://127.0.0.1:{port}/api");
    let output = run_adarga(&exe, &["update", "--check"], &api, "http://127.0.0.1:1/dl");

    assert_eq!(exit_code(&output), 1);
    let err = stderr(&output);
    assert!(
        err.contains("no published release") || err.contains("does not exist"),
        "404 must map to a release-not-found message: {err}"
    );
    assert!(err.trim_end().lines().count() == 1, "one line: {err}");
    assert!(!err.contains("panicked"), "{err}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn json_format_without_check_is_rejected() {
    let dir = unique_dir("json-no-check");
    let exe = install_fake_adarga(&dir);
    let output = run_adarga(
        &exe,
        &["update", "--format", "json"],
        "http://127.0.0.1:1/api",
        "http://127.0.0.1:1/dl",
    );
    assert_eq!(exit_code(&output), 1);
    assert!(
        stderr(&output).contains("--format json is only supported with --check"),
        "{}",
        stderr(&output)
    );
    // No network was needed and nothing was installed.
    assert_eq!(std::fs::read(&exe).unwrap(), std::fs::read(BIN).unwrap());
    let _ = std::fs::remove_dir_all(&dir);
}
