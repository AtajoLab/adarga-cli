# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.5.0](https://github.com/AtajoLab/adarga-cli/compare/v0.4.0...v0.5.0) (2026-12-15)


### Features

* **cli:** guide and enforce the ssh.hardening access preflight ([84a194c](https://github.com/AtajoLab/adarga-cli/commit/84a194cc9054d2314ad47dba6405c74c1aafc973))
* **ssh:** prevent SSH lockout with ssh_access preflight for ssh.hardening ([96deabb](https://github.com/AtajoLab/adarga-cli/commit/96deabb410b26c7a8b406369d155e51a09c135fc))
* **ssh:** require ssh_access preflight before ssh.hardening actions ([d16b4c6](https://github.com/AtajoLab/adarga-cli/commit/d16b4c646c370efa22d3ed5db3e11f55121ae013))


### Bug Fixes

* **ssh:** guide key enrollment instead of a privileged installer ([6f2cbb9](https://github.com/AtajoLab/adarga-cli/commit/6f2cbb97caa8cdda5290929ba9bb792207795f2e))

## [0.4.0](https://github.com/AtajoLab/adarga-cli/compare/v0.3.0...v0.4.0) (2026-12-15)


### Features

* **report:** human terminal text report and phased HTML ([076c04a](https://github.com/AtajoLab/adarga-cli/commit/076c04a9e8e6db61fa731ac7e0ad1fb4e1c48227))


### Bug Fixes

* human report and correct UFW, sudo, ClamAV and time sync remediation ([89da967](https://github.com/AtajoLab/adarga-cli/commit/89da967f2bff918df17544565e8c46d3fdb3b8da))
* **report:** condense human text causes and hide raw diagnostics ([e828474](https://github.com/AtajoLab/adarga-cli/commit/e828474720616f53c5db138f7d443f42bd6a15fb))
* **rules:** correct UFW, sudo, ClamAV and time sync remediation ([a16d171](https://github.com/AtajoLab/adarga-cli/commit/a16d1711e3578c6322036d9e89d2135460c3af76))

## [0.3.0](https://github.com/AtajoLab/adarga-cli/compare/v0.2.0...v0.3.0) (2026-12-14)


### Features

* **cli:** redesign the interactive panel and audit output ([0f0da61](https://github.com/AtajoLab/adarga-cli/commit/0f0da614caa5ee3bcc7db89814e642a529ebfe46))

## [0.2.0](https://github.com/AtajoLab/adarga-cli/compare/v0.1.1...v0.2.0) (2026-12-14)


### Features

* **ci:** publish install.sh with every release and document the release installer ([a82a76a](https://github.com/AtajoLab/adarga-cli/commit/a82a76a659c2efa30fdadebdfcd160f67c8ce83a))
* **ci:** publish install.sh with every release and document the release installer ([43d89c5](https://github.com/AtajoLab/adarga-cli/commit/43d89c57afa87c952cc4c96548a4e237a6a39b0b))
* **cli,tui:** friendly plain output and designed panel ([6dab07c](https://github.com/AtajoLab/adarga-cli/commit/6dab07ce8b4c06d7324759c6ad53b4731b858b7e))
* **cli:** redesign audit and apply output with per-rule progress ([77dbfa0](https://github.com/AtajoLab/adarga-cli/commit/77dbfa0188b9e5a9026460d759c2b22c51c3ae7d))
* **cli:** update command and new-version notice ([2ced562](https://github.com/AtajoLab/adarga-cli/commit/2ced562320ddf35bdd50e8be436e57b63292003a))
* **cli:** update command with atomic self-replacement ([0e30a93](https://github.com/AtajoLab/adarga-cli/commit/0e30a939e3a09b7426ac17da7fc62657edfc4158))
* hybrid terminal experience (polished plain output + full-screen panel) ([44ea17c](https://github.com/AtajoLab/adarga-cli/commit/44ea17c109d5bc33f20edade591cb5f41b4e7975))


### Bug Fixes

* **ci:** pass the repository to the release dispatch ([61a75fc](https://github.com/AtajoLab/adarga-cli/commit/61a75fcc6541c6f5e264f60a0e56f2f003eae55d))
* **ci:** pass the repository to the release dispatch ([6bb3b62](https://github.com/AtajoLab/adarga-cli/commit/6bb3b62679d2c90ff10a31b790c54c70e5cce998))
* **ci:** upload release assets with gh instead of the release action ([742f875](https://github.com/AtajoLab/adarga-cli/commit/742f875040a9e15f6f8cf7c7d275290b7fae1550))
* **ci:** upload release assets with gh instead of the release action ([ebad032](https://github.com/AtajoLab/adarga-cli/commit/ebad032a51b23363c00c4994493ea59681129beb))
* **cli,tui,core:** robustness and safety of panel and engine ([dffcaa5](https://github.com/AtajoLab/adarga-cli/commit/dffcaa51951b0bd75a5589d563b64e5ecc3a5fdd))
* **cli,ui:** readable record table and graceful terminal degradation ([cec5e93](https://github.com/AtajoLab/adarga-cli/commit/cec5e93d7ef13f49edd4a0d7cbddec193004f75b))
* **cli:** harden update against partial writes, planted symlinks and root-supplied overrides ([a2f2e17](https://github.com/AtajoLab/adarga-cli/commit/a2f2e17d166592eea527b9c55e50bf743f7f9ddd))
* **cli:** never write escape sequences to non-TTY stdout ([c3a7dd2](https://github.com/AtajoLab/adarga-cli/commit/c3a7dd2e79268e0739151030c576552939c34831))

## [Unreleased]

### Added

- `adarga update`: self-update from the GitHub releases. Without options
  it resolves the latest release of `AtajoLab/adarga-cli`, downloads the
  platform binary (same assets as `install.sh`), verifies it against the
  release `SHA256SUMS` and replaces the running executable atomically,
  keeping the previous one as `adarga.prev`. `--check` reports only
  (exit `0` up to date, `10` when newer, `1` on error, `--format json`
  supported), `--version <tag>` installs a specific release and `--undo`
  restores the previous binary. 10s network timeout; offline servers get
  one clear line and exit `1`. HTTP via `ureq` with `rustls` (no
  OpenSSL), behind a small client trait so tests use a local server.
- New-version notice in `adarga doctor`: `Update available: X (run:
  sudo adarga update)`, checked at most once every 24 hours, cached
  world-readable in `<state-root>/update-check.json`, bounded to 3
  seconds, never fails the command, and disableable with
  `ADARGA_NO_UPDATE_CHECK=1` or `[update] check = false`. The critical
  commands (`audit`, `apply`, `verify`, `rollback`, `report`, `rules`)
  never perform the check.

### Changed

- **cli:** redesigned plain output — tables for `audit`/`verify`/`rules list`/`rollback`, grouped `doctor` report, summary lines with the next command, consistent palette (TTY + `NO_COLOR` aware, never the only signal), ASCII fallback for symbols, `indicatif` progress for audits and applies, and one-sentence errors with hints plus `--verbose`
- **tui:** full-screen panel (`adarga` with no arguments or `adarga tui`) — Overview, Rules with text/category filters and a detail pane, rule details, Runs with rollback, live per-rule apply progress — running the real engine on a background thread; terminal always restored on exit, panic and Ctrl-C
- **core:** `audit_with_progress` / `apply_with_progress` report per-rule plan/act/verify phases through a callback

Non-interactive behaviour is unchanged: flags, exit codes and `--format json` output keep their meaning.

## [0.1.1](https://github.com/AtajoLab/adarga-cli/compare/v0.1.0...v0.1.1) (2026-12-13)


### Bug Fixes

* **ci:** check out the Dockerfile in the container job ([38f0b4e](https://github.com/AtajoLab/adarga-cli/commit/38f0b4e9f705d5d830411c554953c7ab1fa00467))
* **ci:** check out the Dockerfile in the container job and tag the image without the v prefix ([9665723](https://github.com/AtajoLab/adarga-cli/commit/96657239050f9951d939766f3d8f0520f0ccf4b9))
* **ci:** release tags without the component prefix ([f04073f](https://github.com/AtajoLab/adarga-cli/commit/f04073fa147e2b66b3bf528106b42e7fab4224d0))
* **ci:** release tags without the component prefix ([f435164](https://github.com/AtajoLab/adarga-cli/commit/f435164961ab1869c4df559436d6ada8f4784fd4))
* **ci:** rename the downloaded binary to the name the Dockerfile copies ([7a36a37](https://github.com/AtajoLab/adarga-cli/commit/7a36a370b470f288f82bf53f3e2bdede4a36813c))
* **ci:** rename the downloaded binary to the name the Dockerfile copies ([4e108d8](https://github.com/AtajoLab/adarga-cli/commit/4e108d8f6acd65dd5f5fa72903b31da369fbb7ff))

## 0.1.0 (2026-12-13)


### Features

* adarga first version — standards-referenced Linux hardening CLI ([6babdac](https://github.com/AtajoLab/adarga-cli/commit/6babdac3daf556017e9ebe9aa9bdb3a8a73f5b56))
* adarga first version — standards-referenced Linux hardening CLI ([#1](https://github.com/AtajoLab/adarga-cli/issues/1)) ([6babdac](https://github.com/AtajoLab/adarga-cli/commit/6babdac3daf556017e9ebe9aa9bdb3a8a73f5b56))
* **ci:** install.sh, release pipeline with .deb and container image, release-please ([7880377](https://github.com/AtajoLab/adarga-cli/commit/7880377e27b867c8cdd85442ca3794ff0178e81a))
* **cli:** full command set, doctor, 16 embedded rules, interactive apply ([8cc9a0d](https://github.com/AtajoLab/adarga-cli/commit/8cc9a0d9607d766d6aab27113b43da56fe608194))
* **core:** declarative rule schema and TOML parser ([2c98b86](https://github.com/AtajoLab/adarga-cli/commit/2c98b8682573668fb19a9ef2f35f6ece48b4d313))
* **core:** engine plan/act/verify and run journal with rollback ([3b3d059](https://github.com/AtajoLab/adarga-cli/commit/3b3d05968e66f5e4785202ff24100d4699c827c6))
* **core:** system abstraction, config, profiles and template rendering ([de53681](https://github.com/AtajoLab/adarga-cli/commit/de53681ef455886136e48fdca352a2a819559856))
* **core:** text, JSON and HTML run reports ([6669080](https://github.com/AtajoLab/adarga-cli/commit/6669080e88f110083a209f51e02dcfc08b3df44f))


### Bug Fixes

* **ci:** configure release-please for a virtual Cargo workspace ([f080eb0](https://github.com/AtajoLab/adarga-cli/commit/f080eb0c17f47fead14619c4161d40e6a7615cdd))
* **ci:** configure release-please for a virtual Cargo workspace ([e8526cf](https://github.com/AtajoLab/adarga-cli/commit/e8526cf30b130110211fb2baff12d2b8eda373d8))
* **ci:** install rustfmt and clippy components explicitly ([d5f3133](https://github.com/AtajoLab/adarga-cli/commit/d5f3133f128df09e41e6f24bb81736aaf723fb24))
* **ci:** make release-please start from a clean manifest and chain the release build ([3fd554d](https://github.com/AtajoLab/adarga-cli/commit/3fd554d323dbe183d516061eff5b4c5ca7bb9ac2))
* **ci:** make release-please start from a clean manifest and chain the release build ([452aab1](https://github.com/AtajoLab/adarga-cli/commit/452aab1b7f82ae6850bd5b3690b2e6d6e8ca480f))
* **core:** atomic privileged writes, protected-file redaction, safer rollback ([c11c544](https://github.com/AtajoLab/adarga-cli/commit/c11c544a0c2a61d8c62f5395b9da04deec082466))
* **core:** atomic restore paths; pin CI actions to SHAs ([7a8e2e9](https://github.com/AtajoLab/adarga-cli/commit/7a8e2e9ff3e61b4308ebbe0ae623ca171a8f941d))
* Docker integration script paths, non-TTY-safe checks, SIGPIPE ([23bdbd9](https://github.com/AtajoLab/adarga-cli/commit/23bdbd9135b6abc036511669cbbf6c75c5558009))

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
