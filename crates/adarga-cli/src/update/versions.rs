// SPDX-License-Identifier: Apache-2.0
//! Release version parsing and ordering.
//!
//! Tags follow `vX.Y.Z` with an optional pre-release part
//! (`v0.2.0-rc1`). Ordering is semver-compatible: numeric fields first,
//! and a pre-release always sorts *before* the final release with the
//! same `X.Y.Z`.

use std::cmp::Ordering;
use std::fmt;

use anyhow::{anyhow, Context, Result};

/// One pre-release identifier (`rc`, `1`, ...).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PreId {
    /// Numeric identifiers compare numerically and sort before
    /// alphanumeric ones.
    Num(u64),
    Alpha(String),
}

impl PartialOrd for PreId {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for PreId {
    fn cmp(&self, other: &Self) -> Ordering {
        match (self, other) {
            (PreId::Num(a), PreId::Num(b)) => a.cmp(b),
            (PreId::Num(_), PreId::Alpha(_)) => Ordering::Less,
            (PreId::Alpha(_), PreId::Num(_)) => Ordering::Greater,
            (PreId::Alpha(a), PreId::Alpha(b)) => a.cmp(b),
        }
    }
}

/// A parsed release version (`0.2.0`, `0.2.0-rc1`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Version {
    pub major: u64,
    pub minor: u64,
    pub patch: u64,
    /// Pre-release identifiers; empty for a final release.
    pub pre: Vec<PreId>,
}

impl Version {
    /// Parse a release tag or bare version, with or without the `v`
    /// prefix (`v0.2.0-rc1`, `0.1.1`).
    pub fn parse(input: &str) -> Result<Version> {
        let bare = input.strip_prefix('v').unwrap_or(input);
        let (core, pre) = match bare.split_once('-') {
            Some((core, pre)) => (core, Some(pre)),
            None => (bare, None),
        };
        let invalid = || {
            anyhow!("invalid version tag `{input}` (expected vX.Y.Z with an optional - prerelease)")
        };
        let mut numbers = core.split('.');
        let major = numbers.next().context("missing major version")?;
        let minor = numbers.next().context("missing minor version")?;
        let patch = numbers.next().context("missing patch version")?;
        if numbers.next().is_some() {
            return Err(invalid());
        }
        let parse_number = |text: &str| -> Result<u64> {
            if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
                return Err(invalid());
            }
            text.parse::<u64>().map_err(|_| invalid())
        };
        let pre = match pre {
            Some(pre) => pre
                .split('.')
                .map(|id| {
                    if !id.is_empty() && id.bytes().all(|b| b.is_ascii_digit()) {
                        // Numeric identifiers that do not fit u64 fall
                        // back to alphanumeric ordering.
                        Ok(id
                            .parse::<u64>()
                            .map(PreId::Num)
                            .unwrap_or_else(|_| PreId::Alpha(id.to_string())))
                    } else if id.is_empty() {
                        Err(invalid())
                    } else {
                        Ok(PreId::Alpha(id.to_string()))
                    }
                })
                .collect::<Result<Vec<_>>>()?,
            None => Vec::new(),
        };
        Ok(Version {
            major: parse_number(major)?,
            minor: parse_number(minor)?,
            patch: parse_number(patch)?,
            pre,
        })
    }
}

impl PartialOrd for Version {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Version {
    fn cmp(&self, other: &Self) -> Ordering {
        self.major
            .cmp(&other.major)
            .then_with(|| self.minor.cmp(&other.minor))
            .then_with(|| self.patch.cmp(&other.patch))
            .then_with(|| compare_pre(&self.pre, &other.pre))
    }
}

/// Semver pre-release ordering: empty (final release) sorts after any
/// non-empty pre-release; otherwise identifier by identifier, then by
/// identifier count.
fn compare_pre(a: &[PreId], b: &[PreId]) -> Ordering {
    match (a.is_empty(), b.is_empty()) {
        (true, true) => Ordering::Equal,
        (true, false) => Ordering::Greater,
        (false, true) => Ordering::Less,
        (false, false) => {
            for (x, y) in a.iter().zip(b.iter()) {
                let ordering = x.cmp(y);
                if ordering != Ordering::Equal {
                    return ordering;
                }
            }
            a.len().cmp(&b.len())
        }
    }
}

impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)?;
        for (index, id) in self.pre.iter().enumerate() {
            match id {
                PreId::Num(n) => write!(f, "{}{n}", if index == 0 { "-" } else { "." })?,
                PreId::Alpha(text) => write!(f, "{}{text}", if index == 0 { "-" } else { "." })?,
            }
        }
        Ok(())
    }
}

/// Canonical release tag for a user-supplied version: `0.2.0` and
/// `v0.2.0-rc1` both become `v0.2.0-rc1`; invalid input is rejected.
pub fn normalize_tag(input: &str) -> Result<String> {
    let version = Version::parse(input)?;
    Ok(format!("v{version}"))
}
