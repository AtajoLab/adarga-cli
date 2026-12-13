# Third-party attributions

adarga's own code is original, licensed Apache-2.0 (see LICENSE).

The rule set was written from scratch, referencing the owner's internal
hardening notes and the public standards it cites (ENS RD 311/2022,
CCN-STIC 610-25, CIS Ubuntu Linux Benchmark via the public
ComplianceAsCode repository). No code was copied from GPL-licensed tools.

## Projects consulted

The following Apache-2.0/MIT-licensed projects were consulted for
hardening-technique background. No code was copied from them; ideas were
adapted with thanks:

- **tidynest/linux-hardener** (license: MIT) — hardening technique ideas.
- **Elysium-Labs-EU/themis** (license: MIT) — hardening technique ideas.
- **dev-sec ansible-collection-hardening** (license: Apache-2.0) —
  hardening technique ideas (os_hardening, ssh_hardening roles).
- **ANSSI-FR/actionnable-linux** (license: MIT) — hardening technique ideas.

## Not used, and why

- **Lynis** (CISOfy) and **Canonical Ubuntu Security Guide** are GPL-3.0.
  Their code is not used, copied or adapted, to keep adarga Apache-2.0
  clean. Their existence as reference material for ENS-oriented Ubuntu
  hardening is acknowledged.

## Runtime dependencies

Rust dependencies (crates.io) are listed in the workspace `Cargo.toml` and
kept deliberately small and mainstream: clap, clap_complete, serde,
serde_json, toml, minijinja, dialoguer (with console), include_dir, time,
tracing, tracing-subscriber, anyhow, thiserror, libc, include_dir.
Each is distributed under MIT/Apache-2.0-compatible terms per its own
repository; exact versions are locked in `Cargo.lock`.
