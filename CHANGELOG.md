# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.2.0](https://github.com/AtajoLab/adarga-cli/compare/adarga-v0.1.0...adarga-v0.2.0) (2026-12-13)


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

* **ci:** check out the Dockerfile in the container job ([38f0b4e](https://github.com/AtajoLab/adarga-cli/commit/38f0b4e9f705d5d830411c554953c7ab1fa00467))
* **ci:** check out the Dockerfile in the container job and tag the image without the v prefix ([9665723](https://github.com/AtajoLab/adarga-cli/commit/96657239050f9951d939766f3d8f0520f0ccf4b9))
* **ci:** configure release-please for a virtual Cargo workspace ([f080eb0](https://github.com/AtajoLab/adarga-cli/commit/f080eb0c17f47fead14619c4161d40e6a7615cdd))
* **ci:** configure release-please for a virtual Cargo workspace ([e8526cf](https://github.com/AtajoLab/adarga-cli/commit/e8526cf30b130110211fb2baff12d2b8eda373d8))
* **ci:** install rustfmt and clippy components explicitly ([d5f3133](https://github.com/AtajoLab/adarga-cli/commit/d5f3133f128df09e41e6f24bb81736aaf723fb24))
* **ci:** install the aarch64 cross compiler in the release build ([35fa664](https://github.com/AtajoLab/adarga-cli/commit/35fa6648cf0a030e18e0ed2430352c323371f9b3))
* **ci:** install the aarch64 cross compiler in the release build ([9111b0b](https://github.com/AtajoLab/adarga-cli/commit/9111b0b727ce07737d1c66ade2f07002db4dcb0f))
* **ci:** make release-please start from a clean manifest and chain the release build ([3fd554d](https://github.com/AtajoLab/adarga-cli/commit/3fd554d323dbe183d516061eff5b4c5ca7bb9ac2))
* **ci:** make release-please start from a clean manifest and chain the release build ([452aab1](https://github.com/AtajoLab/adarga-cli/commit/452aab1b7f82ae6850bd5b3690b2e6d6e8ca480f))
* **ci:** rename the downloaded binary to the name the Dockerfile copies ([7a36a37](https://github.com/AtajoLab/adarga-cli/commit/7a36a370b470f288f82bf53f3e2bdede4a36813c))
* **ci:** rename the downloaded binary to the name the Dockerfile copies ([4e108d8](https://github.com/AtajoLab/adarga-cli/commit/4e108d8f6acd65dd5f5fa72903b31da369fbb7ff))
* **core:** atomic privileged writes, protected-file redaction, safer rollback ([c11c544](https://github.com/AtajoLab/adarga-cli/commit/c11c544a0c2a61d8c62f5395b9da04deec082466))
* **core:** atomic restore paths; pin CI actions to SHAs ([7a8e2e9](https://github.com/AtajoLab/adarga-cli/commit/7a8e2e9ff3e61b4308ebbe0ae623ca171a8f941d))
* Docker integration script paths, non-TTY-safe checks, SIGPIPE ([23bdbd9](https://github.com/AtajoLab/adarga-cli/commit/23bdbd9135b6abc036511669cbbf6c75c5558009))
* **release:** align workspace version with the 0.1.0 release ([85b9131](https://github.com/AtajoLab/adarga-cli/commit/85b91318be8ee79ab062d85c48bcf46de922b50c))
* **release:** align workspace version with the 0.1.0 release ([cb09ea1](https://github.com/AtajoLab/adarga-cli/commit/cb09ea189534e373151a13982f29b60ef092ed2e))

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
