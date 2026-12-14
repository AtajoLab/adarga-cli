// SPDX-License-Identifier: Apache-2.0
//! The real release client: `ureq` (blocking, rustls — no OpenSSL).
//!
//! Every call carries a hard timeout, follows GitHub's redirects
//! normally and verifies TLS certificates; there is no way to disable
//! certificate checks. The base URLs can be overridden with
//! `ADARGA_RELEASE_API_URL` / `ADARGA_RELEASE_DOWNLOAD_URL` (test-only).

use std::time::Duration;

use anyhow::{anyhow, Context, Result};

use super::{
    overrides_allowed, read_to_end_limited, Asset, Release, ReleaseAssets, ReleaseClient, Target,
    ENV_API_URL, ENV_DOWNLOAD_URL, SUMS_ASSET,
};

/// Hard timeout for every network call of `adarga update`.
pub const NETWORK_TIMEOUT: Duration = Duration::from_secs(10);

/// Default GitHub API base (no trailing slash).
const DEFAULT_API_URL: &str = "https://api.github.com/repos/AtajoLab/adarga-cli";
/// Default download base (no trailing slash); mirrors `install.sh`, which
/// downloads from `<base>/latest/download/<asset>` and
/// `<base>/download/<tag>/<asset>`.
const DEFAULT_DOWNLOAD_URL: &str = "https://github.com/AtajoLab/adarga-cli/releases";

/// Refuse absurd payloads: release binaries are a few megabytes.
const MAX_BODY: usize = 256 * 1024 * 1024;

/// Test-only GitHub API base override. Ignored when running as root
/// (see [`overrides_allowed`]): a `sudo adarga update` must always
/// talk to the real GitHub endpoints, whatever the environment says.
pub fn api_base() -> String {
    if !overrides_allowed() {
        return DEFAULT_API_URL.to_string();
    }
    std::env::var(ENV_API_URL).unwrap_or_else(|_| DEFAULT_API_URL.to_string())
}

/// Test-only download base override; same root gating as [`api_base`].
pub fn download_base() -> String {
    if !overrides_allowed() {
        return DEFAULT_DOWNLOAD_URL.to_string();
    }
    std::env::var(ENV_DOWNLOAD_URL).unwrap_or_else(|_| DEFAULT_DOWNLOAD_URL.to_string())
}

/// Transport error with its HTTP status, when the server answered.
pub(crate) struct HttpError {
    pub status: Option<u16>,
    pub message: String,
}

/// One HTTP GET, mapped to a single clear error line. `not_found` builds
/// the error for HTTP 404 (the API answers 404 for missing releases).
fn fetch(
    agent: &ureq::Agent,
    url: &str,
    not_found: impl FnOnce() -> anyhow::Error,
) -> Result<Vec<u8>> {
    let response = agent
        .get(url)
        .set(
            "User-Agent",
            &format!("adarga/{}", env!("CARGO_PKG_VERSION")),
        )
        .call()
        .map_err(|error| match error {
            ureq::Error::Status(code, _) => HttpError {
                status: Some(code),
                message: format!("{url} answered HTTP {code}"),
            },
            ureq::Error::Transport(transport) => HttpError {
                status: None,
                // One clear line, never a stack trace. ureq's transport
                // display already names the URL and cause.
                message: format!(
                    "network error: {}",
                    transport
                        .to_string()
                        .lines()
                        .next()
                        .unwrap_or("network error")
                ),
            },
        })
        .and_then(|response| {
            read_to_end_limited(response.into_reader(), MAX_BODY).map_err(|e| HttpError {
                status: None,
                message: format!("cannot read {url}: {e}"),
            })
        });
    match response {
        Ok(body) => Ok(body),
        Err(HttpError {
            status: Some(404), ..
        }) => Err(not_found()),
        Err(error) => Err(anyhow!("{}", error.message)),
    }
}

/// `ureq` client with a fixed timeout and rustls TLS.
pub struct UreqReleaseClient {
    agent: ureq::Agent,
}

impl UreqReleaseClient {
    pub fn new() -> Self {
        Self::with_timeout(NETWORK_TIMEOUT)
    }

    pub fn with_timeout(timeout: Duration) -> Self {
        let agent = ureq::AgentBuilder::new()
            .timeout(timeout)
            .redirects(5)
            .build();
        Self { agent }
    }

    fn fetch_json(&self, url: &str, not_found: impl FnOnce() -> anyhow::Error) -> Result<Release> {
        let body = fetch(&self.agent, url, not_found)?;
        let release: Release = serde_json::from_slice(&body)
            .with_context(|| format!("parsing release metadata from {url}"))?;
        if release.tag_name.is_none() {
            return Err(anyhow!("{url} returned a release without a tag"));
        }
        Ok(release)
    }
}

impl Default for UreqReleaseClient {
    fn default() -> Self {
        Self::new()
    }
}

impl ReleaseClient for UreqReleaseClient {
    fn latest_release(&self) -> Result<Release> {
        let url = format!("{}/releases/latest", api_base());
        self.fetch_json(&url, || {
            anyhow!(
                "no published release of AtajoLab/adarga-cli exists yet (see https://github.com/AtajoLab/adarga-cli/releases)"
            )
        })
    }

    fn release_by_tag(&self, tag: &str) -> Result<Release> {
        let url = format!("{}/releases/tags/{tag}", api_base());
        self.fetch_json(&url, || {
            anyhow!(
                "release {tag} does not exist for AtajoLab/adarga-cli (see https://github.com/AtajoLab/adarga-cli/releases)"
            )
        })
    }

    fn download(&self, asset: &Asset) -> Result<Vec<u8>> {
        fetch(&self.agent, &asset.url, || {
            anyhow!("{} not found on the release server", asset.name)
        })
        .with_context(|| format!("downloading {}", asset.name))
    }
}

/// Resolve the assets of `release` for `target`, mirroring the URL shapes
/// of `install.sh`: `<base>/latest/download/<asset>` for the latest
/// release and `<base>/download/<tag>/<asset>` for a specific tag.
pub fn resolve_assets_with(
    download_base: &str,
    target: &Target,
    release: &Release,
) -> Result<ReleaseAssets> {
    use super::asset_name_for_platform;

    let version = release.version()?;
    let asset = asset_name_for_platform(std::env::consts::OS, std::env::consts::ARCH)?;
    let base = match target {
        Target::Latest => format!("{download_base}/latest/download"),
        Target::Tag(tag) => format!("{download_base}/download/{tag}"),
    };
    Ok(ReleaseAssets {
        version,
        binary: Asset {
            name: asset.to_string(),
            url: format!("{base}/{asset}"),
        },
        sums: Asset {
            name: SUMS_ASSET.to_string(),
            url: format!("{base}/{SUMS_ASSET}"),
        },
    })
}

/// Resolve the download assets using the configured (env-overridable)
/// download base.
pub fn resolve_assets(target: &Target, release: &Release) -> Result<ReleaseAssets> {
    resolve_assets_with(&download_base(), target, release)
}
