# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-02-14

### Added

- Cargo workspace with `adarga-core` (engine) and `adarga-cli` (binary `adarga`).
- Declarative, versioned TOML rule schema (audit / apply / verify phases)
  interpreted by the engine; adding a rule requires no Rust change.
- First rule set (16 rules, base profile) implementing the reference
  hardening steps: unattended security upgrades, UFW perimeter, sshd
  hardening drop-in, legal banner, unused kernel modules, sysctl hardening,
  core-dump limits, identity-file permissions, auditd watch rules, fail2ban,
  ClamAV, systemd-timesyncd, unused-service disabling, sudo policy,
  AppArmor, and a swap audit (informational).
- `container-host` profile extending `base` for Docker/Dokploy hosts.
- Commands: `doctor`, `audit`, `apply` (interactive checkbox selection of
  non-compliant rules; `--only`/`--yes` non-interactive path; `--dry-run`
  prints the plan), `verify`, `rollback`, `report` (text/JSON/HTML),
  `rules list|show`, `completion`.
- Run journal under `/var/lib/adarga/runs/<run-id>/` with per-file backups,
  service state and command evidence; `rollback` replays it in reverse.
- Safety rails: dry-run by default for plan inspection, `visudo -cf`
  validation before sudoers installation, `sshd -t` validation after sshd
  changes with automatic restore on failure, exclusive run lock.
- Evidence reports listing every rule with its ENS/CIS/CCN-STIC references
  and result, HTML-escaped, for public-sector clients.
- GitHub Actions CI (`fmt`, `clippy -D warnings`, `test`) and musl static
  release builds for x86_64 and aarch64 attached to GitHub Releases.
- Docker-based integration run (`tests/integration/run.sh`, ubuntu:24.04).
- Documentation: README, rule-format guide, contributing guide, security
  policy, third-party attributions.
