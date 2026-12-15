// SPDX-License-Identifier: Apache-2.0
//! Report CLI tests: a synthetic four-rule run exercising the diagnosed
//! cases, TTY vs pipe defaults, --out extension inference, format
//! compatibility and historical manifests without newer optional fields.
//!
//! Every test uses an isolated `--state-root` under the OS temp directory
//! and never touches the host.

use std::path::{Path, PathBuf};
use std::process::Command;

const RUN_ID: &str = "20260214T101500Z-p9000-1";

fn unique_dir(label: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    std::env::temp_dir().join(format!(
        "adarga-report-cli-{label}-{}-{nanos}",
        std::process::id()
    ))
}

fn adarga() -> Command {
    Command::new(env!("CARGO_BIN_EXE_adarga"))
}

/// Synthetic manifest with four rules: UFW fail, sudo visudo-rs
/// incompatibility fail, ClamAV fixed with a freshclam warning, and time
/// sync skipped for an active verified alternative provider. The sudo
/// rule omits every optional field to model a historical manifest.
const MANIFEST: &str = r#"{
  "run_id": "20260214T101500Z-p9000-1",
  "started_at": "2026-02-14T10:15:00Z",
  "finished_at": "2026-02-14T10:16:10Z",
  "profile": "base",
  "dry_run": false,
  "rules": [
    {
      "id": "firewall.ufw",
      "title": "Perimeter firewall (UFW)",
      "severity": "high",
      "refs": {"ens": "mp.com.1", "cis": "package_ufw_installed", "ccn_stic": ""},
      "status": "failed",
      "message": "verification failed: ufw policy: active, deny incoming, allow outgoing (firewall is inactive (Status: inactive))",
      "checks": [
        {"summary": "ufw policy: active, deny incoming, allow outgoing", "passed": false, "detail": "firewall is inactive (Status: inactive)"}
      ],
      "post_checks": [
        {"summary": "ufw policy: active, deny incoming, allow outgoing", "passed": false, "detail": "firewall is inactive (Status: inactive)"}
      ],
      "commands": [
        {"argv": "ufw status verbose", "exit_code": 0, "stdout_excerpt": "Status: inactive", "stderr_excerpt": ""}
      ]
    },
    {
      "id": "sudo.policy",
      "title": "sudo policy hardening",
      "severity": "high",
      "status": "failed",
      "message": "validation incompatible (exit 1): the host `visudo` validator (visudo-rs) rejects required settings: iolog_dir, log_input, log_output. The full policy was kept and the file was NOT installed. Next: reconcile the host `visudo` validator with the required sudoers Defaults, then re-run. Validator output: /tmp/adarga-state/runs/20261214235743Z-p1786-1/validate/1.tmp:5:10: syntax error: unknown setting: 'log_input' Defaults log_input ^~~~~~~~~ /tmp/adarga-state/runs/20261214235743Z-p1786-1/validate/1.tmp:6:10: syntax error: unknown setting: 'log_output' Defaults log_output ^~~~~~~~~~"
    },
    {
      "id": "clamav.daemon",
      "title": "Antimalware (ClamAV daemon)",
      "severity": "medium",
      "refs": {"ens": "op.exp.6", "cis": "", "ccn_stic": "CCN-STIC 610-25 Anexo C.3.3"},
      "status": "fixed",
      "message": "remediated and verified",
      "checks": [
        {"summary": "package installed: clamav-daemon", "passed": true, "detail": "install ok installed"},
        {"summary": "service active: clamav-daemon", "passed": false, "detail": "not active"}
      ],
      "post_checks": [
        {"summary": "package installed: clamav-daemon", "passed": true, "detail": "install ok installed"},
        {"summary": "service active: clamav-daemon", "passed": true, "detail": "active"}
      ],
      "files": [
        {"path": "/etc/clamav/private.conf", "existed": true, "content": "TOP-SECRET-CONTENT", "mode": 420, "owner": "root", "group": "root"}
      ],
      "commands": [
        {"argv": "freshclam", "exit_code": 2, "stdout_excerpt": "", "stderr_excerpt": "ERROR: Problem with internal logger (UpdateLogFile = /var/log/clamav/freshclam.log)"}
      ],
      "warnings": [
        "freshclam reported an error; ClamAV signature freshness was NOT verified by this run (this warning does not show whether signatures are up to date or stale): exit code 2: ERROR: Problem with internal logger"
      ]
    },
    {
      "id": "timesync.timesyncd",
      "title": "Time synchronisation (systemd-timesyncd)",
      "severity": "medium",
      "refs": {"ens": "op.exp.8", "cis": "service_timesyncd_configured", "ccn_stic": ""},
      "status": "skipped",
      "message": "alternative NTP provider `chrony` is active and the clock is synchronised; the systemd-timesyncd-specific policy does not apply and no configuration was changed (provider detected: `chrony` active; synchronisation verified by `timedatectl show -p NTPSynchronized --value` = `yes`)"
    }
  ]
}"#;

fn write_state(label: &str) -> PathBuf {
    let dir = unique_dir(label);
    let run_dir = dir.join("runs").join(RUN_ID);
    std::fs::create_dir_all(&run_dir).unwrap();
    std::fs::write(run_dir.join("manifest.json"), MANIFEST).unwrap();
    dir
}

fn state_arg(state: &Path) -> String {
    state.to_string_lossy().into_owned()
}

fn flatten(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn script_available() -> bool {
    Command::new("script")
        .arg("--version")
        .output()
        .map(|output| output.status.success())
        .unwrap_or(false)
}

#[test]
fn piped_report_keeps_html_default_with_labelled_phases() {
    let state = write_state("pipe");
    let output = adarga()
        .args([
            "--state-root",
            &state_arg(&state),
            "report",
            "--run",
            RUN_ID,
        ])
        .output()
        .unwrap();
    let _ = std::fs::remove_dir_all(&state);
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(stdout.starts_with("<!DOCTYPE html>"), "{stdout}");
    for phase in [
        "Initial state (audit phase)",
        "Changes (apply phase)",
        "Final verification (verify phase)",
        "Warnings (apply phase)",
    ] {
        assert!(stdout.contains(phase), "missing phase: {phase}");
    }
    assert!(stdout.contains("class=\"badge fixed\""));
    assert!(stdout.contains("class=\"badge fail\""));
    assert!(stdout.contains("class=\"badge skip\""));
    let flat = flatten(&stdout);
    assert!(flat.contains("signature freshness was NOT verified"));
    assert!(flat.contains("alternative NTP provider `chrony` is active"));
    // The historical sudo rule has no stored checks: phases say so instead
    // of inferring success.
    assert!(stdout.contains("No audit evidence recorded."));
    assert!(stdout.contains("Not recorded."));
    // The HTML keeps the full recorded validator diagnosis as evidence.
    assert!(stdout.contains("Validator output"));
    assert!(stdout.contains("/validate/1.tmp"));
    // Backup content never reaches the HTML report.
    assert!(!stdout.contains("TOP-SECRET-CONTENT"));
    // Non-TTY stdout carries no ESC byte.
    assert!(!stdout.contains('\u{1b}'));
    let _ = state;
}

#[test]
fn explicit_text_report_is_human_80_columns_and_hides_refs() {
    let state = write_state("text");
    let output = adarga()
        .args([
            "--state-root",
            &state_arg(&state),
            "report",
            "--run",
            RUN_ID,
            "--format",
            "text",
        ])
        .output()
        .unwrap();
    let _ = std::fs::remove_dir_all(&state);
    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(stdout.starts_with("adarga run report\n"), "{stdout}");
    assert!(stdout.contains("Run:      20260214T101500Z-p9000-1"));
    assert!(stdout.contains("Profile:  base"));
    assert!(stdout.contains("Started:  2026-02-14 10:15 UTC"));
    assert!(stdout.contains("4 rules: 0 pass, 1 fixed, 2 fail, 1 skip, 0 error, 0 planned"));
    let flat = flatten(&stdout);
    assert!(flat.contains("1 fixed rule with warnings, counted once as fixed (not as failures)"));
    assert!(flat.contains("[FIXED] medium clamav.daemon"));
    assert!(flat.contains("signature freshness was NOT verified"));
    assert!(flat.contains("[SKIP] medium timesync.timesyncd"));
    assert!(flat.contains("alternative NTP provider `chrony` is active"));
    // References and detailed diagnostics are reserved for --verbose/HTML.
    assert!(!stdout.contains("ENS mp.com.1"));
    assert!(!stdout.contains("CIS package_ufw_installed"));
    assert!(!stdout.contains("Command evidence"));
    assert!(!stdout.contains("ufw status verbose"));
    // Normal human text keeps a short actionable cause: validator and
    // rejected settings, the not-installed note, one next step, no raw
    // validator output, temp paths, config fragments or ISO precision.
    assert!(flat.contains("[FAIL] high sudo.policy"));
    assert!(flat.contains("validation incompatible: the host `visudo` validator (visudo-rs) rejects required settings: iolog_dir, log_input, log_output; the file was NOT installed"), "{stdout}");
    assert!(!stdout.contains("Validator output"));
    assert!(!stdout.contains("/validate/"));
    assert!(!stdout.contains("Defaults log_input"));
    assert!(!stdout.contains("Next:"));
    assert!(!stdout.contains("2026-02-14T10:15:00Z"));
    assert_eq!(stdout.matches("next:").count(), 4, "{stdout}");
    // UFW inactive never reads as an active policy in the human text.
    assert!(!stdout.contains("ufw policy: active"));
    assert!(flat.contains("ufw policy check failed: firewall is inactive (Status: inactive)"));
    // FIXED with warnings does not repeat the generic success message.
    assert!(!stdout.contains("remediated and verified"));
    assert!(!stdout.contains("note:"));
    // 80-column limit and no ANSI escapes.
    for line in stdout.lines() {
        assert!(
            line.chars().count() <= 80,
            "line over 80 columns ({}): {line}",
            line.chars().count()
        );
    }
    assert!(!stdout.contains('\u{1b}'));
}

#[test]
fn verbose_text_includes_references_and_stored_evidence() {
    let state = write_state("verbose");
    let output = adarga()
        .args([
            "--verbose",
            "--state-root",
            &state_arg(&state),
            "report",
            "--run",
            RUN_ID,
            "--format",
            "text",
        ])
        .output()
        .unwrap();
    let _ = std::fs::remove_dir_all(&state);
    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(stdout.contains("Rule details (--verbose)"));
    assert!(stdout.contains("ENS mp.com.1"));
    assert!(stdout.contains("CIS package_ufw_installed"));
    assert!(stdout.contains("initial state:"));
    assert!(stdout.contains("final verification:"));
    assert!(stdout.contains("ufw status verbose (exit 0)"));
    assert!(stdout.contains("freshclam (exit 2)"));
    // Full raw diagnosis and ISO timestamps are available with --verbose.
    assert!(stdout.contains("Validator output"));
    assert!(stdout.contains("/validate/1.tmp"));
    assert!(stdout.contains("Defaults log_input"));
    assert!(stdout.contains("started 2026-02-14T10:15:00Z"));
    for line in stdout.lines() {
        assert!(line.chars().count() <= 80, "line too long: {line}");
    }
}

#[test]
fn json_report_keeps_compatible_shape_and_strips_backup_contents() {
    let state = write_state("json");
    let output = adarga()
        .args([
            "--state-root",
            &state_arg(&state),
            "report",
            "--run",
            RUN_ID,
            "--format",
            "json",
        ])
        .output()
        .unwrap();
    let _ = std::fs::remove_dir_all(&state);
    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout).unwrap();
    let value: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(value["run_id"], RUN_ID);
    assert_eq!(value["profile"], "base");
    assert_eq!(value["dry_run"], false);
    assert_eq!(value["rules"].as_array().unwrap().len(), 4);
    assert_eq!(value["rules"][2]["status"], "fixed");
    assert!(value["rules"][2]["warnings"][0]
        .as_str()
        .unwrap()
        .contains("NOT verified"));
    assert!(value["rules"][3]["status"] == "skipped");
    // Historical manifest fields default cleanly in the JSON output.
    // JSON evidence is unchanged and still carries the raw diagnosis.
    assert!(value["rules"][1]["message"]
        .as_str()
        .unwrap()
        .contains("Validator output: /tmp/adarga-state/runs/"));
    assert_eq!(value["rules"][1]["checks"].as_array().unwrap().len(), 0);
    assert_eq!(
        value["rules"][1]["post_checks"].as_array().unwrap().len(),
        0
    );
    // Backup contents are stripped; the file metadata stays.
    assert!(!stdout.contains("TOP-SECRET-CONTENT"));
    assert!(value["rules"][2]["files"][0]["content"].is_null());
    assert_eq!(
        value["rules"][2]["files"][0]["path"],
        "/etc/clamav/private.conf"
    );
    assert!(!stdout.contains('\u{1b}'));
}

#[test]
fn out_without_format_infers_html_txt_json_and_keeps_html_otherwise() {
    let state = write_state("out");
    let out_dir = unique_dir("out-files");
    std::fs::create_dir_all(&out_dir).unwrap();

    // .txt -> text
    let txt = out_dir.join("report.txt");
    let output = adarga()
        .args([
            "--state-root",
            &state_arg(&state),
            "report",
            "--run",
            RUN_ID,
            "--out",
            txt.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(output.status.success());
    assert!(String::from_utf8_lossy(&output.stdout).contains("Report written to"));
    let txt_content = std::fs::read_to_string(&txt).unwrap();
    assert!(
        txt_content.starts_with("adarga run report\n"),
        "{txt_content}"
    );

    // .json -> json
    let json = out_dir.join("report.json");
    let output = adarga()
        .args([
            "--state-root",
            &state_arg(&state),
            "report",
            "--run",
            RUN_ID,
            "--out",
            json.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(output.status.success());
    let json_content = std::fs::read_to_string(&json).unwrap();
    let value: serde_json::Value = serde_json::from_str(&json_content).unwrap();
    assert_eq!(value["run_id"], RUN_ID);

    // .html -> html
    let html = out_dir.join("report.html");
    let output = adarga()
        .args([
            "--state-root",
            &state_arg(&state),
            "report",
            "--run",
            RUN_ID,
            "--out",
            html.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(output.status.success());
    assert!(std::fs::read_to_string(&html)
        .unwrap()
        .starts_with("<!DOCTYPE html>"));

    // Other extension keeps the previous html default.
    let unknown = out_dir.join("report.bin");
    let output = adarga()
        .args([
            "--state-root",
            &state_arg(&state),
            "report",
            "--run",
            RUN_ID,
            "--out",
            unknown.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(output.status.success());
    assert!(std::fs::read_to_string(&unknown)
        .unwrap()
        .starts_with("<!DOCTYPE html>"));

    // Explicit --format wins over the extension.
    let explicit = out_dir.join("explicit.txt");
    let output = adarga()
        .args([
            "--state-root",
            &state_arg(&state),
            "report",
            "--run",
            RUN_ID,
            "--format",
            "json",
            "--out",
            explicit.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(output.status.success());
    let _: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&explicit).unwrap()).unwrap();

    let _ = std::fs::remove_dir_all(&out_dir);
    let _ = std::fs::remove_dir_all(&state);
}

#[test]
fn interactive_terminal_defaults_to_text_and_honours_explicit_format() {
    if !script_available() {
        eprintln!("SKIP: `script` is not available; cannot allocate a PTY");
        return;
    }
    let state = write_state("tty");
    let bin = env!("CARGO_BIN_EXE_adarga");
    let command = format!(
        "{} --state-root {} report --run {}",
        bin,
        state.display(),
        RUN_ID
    );
    let output = Command::new("script")
        .args(["-qec", &command, "/dev/null"])
        .env("NO_COLOR", "1")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout).replace('\r', "");
    assert!(stdout.contains("adarga run report"), "{stdout}");
    assert!(!stdout.contains("<!DOCTYPE html>"), "{stdout}");
    assert!(!stdout.contains('\u{1b}'));
    // PTY regression for the observed visudo-rs output: short cause, one
    // next step, no temp paths, config fragments or raw validator dump.
    let flat = flatten(&stdout);
    assert!(
        flat.contains("visudo-rs) rejects required settings"),
        "{stdout}"
    );
    assert!(flat.contains("the file was NOT installed"), "{stdout}");
    assert!(!stdout.contains("Validator output"), "{stdout}");
    assert!(!stdout.contains("/validate/1.tmp"), "{stdout}");
    assert!(!stdout.contains("Defaults log_input"), "{stdout}");
    assert!(!stdout.contains("Next:"), "{stdout}");
    assert!(!stdout.contains("2026-02-14T10:15:00Z"), "{stdout}");
    assert!(
        flat.contains("ufw policy check failed: firewall is inactive (Status: inactive)"),
        "{stdout}"
    );
    assert!(!stdout.contains("ufw policy: active"), "{stdout}");
    assert!(!stdout.contains("remediated and verified"), "{stdout}");

    // Explicit --format html is respected even on a TTY.
    let command = format!(
        "{} --state-root {} report --run {} --format html",
        bin,
        state.display(),
        RUN_ID
    );
    let output = Command::new("script")
        .args(["-qec", &command, "/dev/null"])
        .output()
        .unwrap();
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("<!DOCTYPE html>"), "{stdout}");

    // TTY with --out .html and no --format writes HTML (inferred), not text.
    let out_path = state.join("tty-out.html");
    let command = format!(
        "{} --state-root {} report --run {} --out {}",
        bin,
        state.display(),
        RUN_ID,
        out_path.display()
    );
    let output = Command::new("script")
        .args(["-qec", &command, "/dev/null"])
        .output()
        .unwrap();
    assert!(output.status.success());
    assert!(std::fs::read_to_string(&out_path)
        .unwrap()
        .starts_with("<!DOCTYPE html>"));
    let _ = std::fs::remove_dir_all(&state);
}

#[test]
fn unsupported_pdf_format_is_rejected_and_help_explains_formats() {
    let state = write_state("pdf");
    let output = adarga()
        .args([
            "--state-root",
            &state_arg(&state),
            "report",
            "--run",
            RUN_ID,
            "--format",
            "pdf",
        ])
        .output()
        .unwrap();
    let _ = std::fs::remove_dir_all(&state);
    assert_eq!(output.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("unknown report format `pdf`"), "{stderr}");
    assert!(output.stdout.is_empty(), "no output should be produced");

    let help = adarga().args(["report", "--help"]).output().unwrap();
    assert!(help.status.success());
    let help_text = String::from_utf8_lossy(&help.stdout);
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
            help_text.contains(expected),
            "report --help missing `{expected}`:\n{help_text}"
        );
    }
}
