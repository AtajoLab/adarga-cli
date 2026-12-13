# Contributing

Thanks for your interest in improving `adarga`.

## Development setup

- Rust stable (pinned in `rust-toolchain.toml`).
- `cargo fmt`, `cargo clippy --all-targets -- -D warnings` and `cargo test`
  must pass; CI enforces them on every push and pull request.
- Integration checks: `tests/integration/run.sh` runs the binary inside an
  `ubuntu:24.04` Docker container; it skips cleanly when Docker is
  unavailable.

## Ground rules

- **Rules over code.** Hardening behaviour lives in declarative TOML rules
  (`crates/adarga-cli/rules/`), not in Rust. Follow `docs/rules.md`.
- **Standards references are verified or empty.** ENS codes must come from
  the verified RD 311/2022 Anexo II list; CIS identifiers only from the
  public ComplianceAsCode repository; CCN-STIC sections as supplied by the
  owner or empty. Never invent an identifier.
- **No secrets.** Never commit credentials, tokens, hostnames or IP
  addresses from real servers or internal reference material.
- **Safety first.** New remediation actions must be idempotent, journalled
  (file writes go through `write_file`), validated where dangerous (sudoers
  with `visudo -cf`, sshd with `sshd -t`), and rollback-documented.
- **Tests with every change.** Unit tests for engine behaviour, rule-level
  tests via the embedded-rule suite, and integration coverage for anything
  user-visible.
- **Small reviewable changes.** Keep pull requests focused; split large
  rule additions from engine changes.

## Commits

Conventional Commits (`feat:`, `fix:`, `docs:`, `chore:`, `test:`), each
commit holding a reviewable unit: code with its tests and docs.

## License

By contributing you agree your work is released under the repository's
Apache-2.0 license (SPDX headers included in source files).
