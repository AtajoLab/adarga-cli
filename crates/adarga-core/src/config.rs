// SPDX-License-Identifier: Apache-2.0
//! Host configuration (`/etc/adarga/config.toml`) and profile parameter
//! resolution.
//!
//! Configuration is a plain TOML table deep-merged over the rule defaults
//! and the profile overrides, in that order (config wins). Any key in the
//! config file is usable in rule templates; adding a knob requires no Rust
//! changes.

use serde::{Deserialize, Serialize};

use crate::system::System;

/// Load the host configuration table from `path` (missing file is fine and
/// yields an empty table; malformed TOML is an error).
pub fn load_config_table(system: &dyn System, path: &str) -> Result<toml::Table, ConfigError> {
    match system.read_file(path) {
        Ok(content) => {
            let table: toml::Table =
                toml::from_str(&content).map_err(|e| ConfigError::Invalid {
                    path: path.to_string(),
                    message: e.to_string(),
                })?;
            Ok(table)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(toml::Table::new()),
        Err(e) => Err(ConfigError::Io(e)),
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("cannot read config `{path}`: {message}")]
    Invalid { path: String, message: String },
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
}

/// Deep-merge `overlay` onto `base`; tables merge recursively and every
/// other value replaces the base. Returns a new table.
pub fn deep_merge(base: &toml::Table, overlay: &toml::Table) -> toml::Table {
    let mut merged = base.clone();
    for (key, value) in overlay {
        match (merged.get(key), value) {
            (Some(toml::Value::Table(existing)), toml::Value::Table(new)) => {
                let nested = deep_merge(existing, new);
                merged.insert(key.clone(), toml::Value::Table(nested));
            }
            _ => {
                merged.insert(key.clone(), value.clone());
            }
        }
    }
    merged
}

/// A hardening profile: a named selection and parameterisation of rules.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Profile {
    /// Stable profile name, e.g. `container-host`.
    pub name: String,
    /// Parent profile whose selection and parameters this extends.
    #[serde(default)]
    pub extends: Option<String>,
    /// Rule ids to exclude from the parent selection.
    #[serde(default)]
    pub skip_rules: Vec<String>,
    /// Per-rule parameter overlays applied over the rules' own defaults.
    #[serde(default)]
    pub rule_params: std::collections::BTreeMap<String, toml::Table>,
}

impl Profile {
    pub fn from_toml_str(source: &str) -> Result<Self, ConfigError> {
        toml::from_str(source).map_err(|e| ConfigError::Invalid {
            path: "<profile>".to_string(),
            message: e.to_string(),
        })
    }
}

/// A profile with its inheritance chain resolved.
#[derive(Debug, Clone, Default)]
pub struct ResolvedProfile {
    pub name: String,
    pub skip_rules: Vec<String>,
    pub rule_params: std::collections::BTreeMap<String, toml::Table>,
}

impl ResolvedProfile {
    /// Resolve `name` against the full set of profiles, walking `extends`
    /// chains (parent first so children override parents).
    pub fn resolve(profiles: &[Profile], name: &str) -> Result<Self, ConfigError> {
        let mut chain: Vec<&Profile> = Vec::new();
        let mut current = name.to_string();
        loop {
            let profile = profiles.iter().find(|p| p.name == current).ok_or_else(|| {
                ConfigError::Invalid {
                    path: "<profile>".to_string(),
                    message: format!("unknown profile `{current}`"),
                }
            })?;
            chain.push(profile);
            match &profile.extends {
                Some(parent) => {
                    if chain.iter().any(|p| p.name == parent.as_str()) {
                        return Err(ConfigError::Invalid {
                            path: "<profile>".to_string(),
                            message: format!("profile inheritance cycle at `{current}`"),
                        });
                    }
                    current = parent.clone();
                }
                None => break,
            }
        }

        let mut resolved = ResolvedProfile {
            name: name.to_string(),
            ..Default::default()
        };
        for profile in chain.iter().rev() {
            resolved
                .skip_rules
                .extend(profile.skip_rules.iter().cloned());
            for (rule_id, overlay) in &profile.rule_params {
                let entry = resolved.rule_params.entry(rule_id.clone()).or_default();
                *entry = deep_merge(entry, overlay);
            }
        }
        Ok(resolved)
    }
}

/// Resolve the parameters for one rule: rule defaults < profile overlay <
/// host config (config wins).
pub fn resolve_params(
    rule_defaults: &std::collections::BTreeMap<String, toml::Value>,
    profile_overlay: Option<&toml::Table>,
    config: &toml::Table,
) -> toml::Table {
    let mut params: toml::Table = rule_defaults
        .iter()
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    if let Some(overlay) = profile_overlay {
        params = deep_merge(&params, overlay);
    }
    deep_merge(&params, config)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::system::MockSystem;

    #[test]
    fn missing_config_is_empty_table() {
        let system = MockSystem::new();
        let table = load_config_table(&system, "/etc/adarga/config.toml").unwrap();
        assert!(table.is_empty());
    }

    #[test]
    fn config_roundtrip_and_errors() {
        let system = MockSystem::new();
        system.add_file(
            "/etc/adarga/config.toml",
            "[firewall]\nallowed_ports = [22, 80]\n",
        );
        let table = load_config_table(&system, "/etc/adarga/config.toml").unwrap();
        let ports = table
            .get("firewall")
            .and_then(|v| v.as_table())
            .unwrap()
            .get("allowed_ports")
            .unwrap()
            .as_array()
            .unwrap();
        assert_eq!(ports.len(), 2);

        system.add_file("/bad.toml", "not [ valid");
        assert!(load_config_table(&system, "/bad.toml").is_err());
    }

    #[test]
    fn deep_merge_semantics() {
        let base: toml::Table = toml::from_str(
            "[firewall]\nallowed_ports = [22]\ntrusted_interface = \"\"\n[ssh]\nallow_users = []\n",
        )
        .unwrap();
        let overlay: toml::Table =
            toml::from_str("[firewall]\nallowed_ports = [22, 80, 443]\n").unwrap();
        let merged = deep_merge(&base, &overlay);
        let firewall = merged.get("firewall").unwrap().as_table().unwrap();
        assert_eq!(
            firewall
                .get("allowed_ports")
                .unwrap()
                .as_array()
                .unwrap()
                .len(),
            3
        );
        // Untouched sibling keys survive.
        assert_eq!(
            firewall.get("trusted_interface").unwrap().as_str(),
            Some("")
        );
        assert!(merged.get("ssh").is_some());
    }

    #[test]
    fn profile_parsing_and_resolution() {
        let base = Profile::from_toml_str("name = \"base\"\n").unwrap();
        let container = Profile::from_toml_str(
            r#"
name = "container-host"
extends = "base"
skip_rules = ["sysctl.ip_forward_off"]

[rule_params."sysctl.hardening"]
key = "value"

[rule_params."firewall.ufw".firewall]
trusted_interface = "docker0"
"#,
        )
        .unwrap();
        let profiles = vec![base, container];

        let resolved = ResolvedProfile::resolve(&profiles, "container-host").unwrap();
        assert_eq!(resolved.skip_rules, vec!["sysctl.ip_forward_off"]);
        let ufw = resolved.rule_params.get("firewall.ufw").unwrap();
        assert_eq!(
            ufw.get("firewall")
                .and_then(|v| v.as_table())
                .and_then(|t| t.get("trusted_interface"))
                .and_then(|v| v.as_str()),
            Some("docker0")
        );
        assert_eq!(
            resolved
                .rule_params
                .get("sysctl.hardening")
                .and_then(|t| t.get("key"))
                .and_then(|v| v.as_str()),
            Some("value")
        );

        // Base itself resolves with no skips or params.
        let resolved_base = ResolvedProfile::resolve(&profiles, "base").unwrap();
        assert!(resolved_base.skip_rules.is_empty());

        assert!(ResolvedProfile::resolve(&profiles, "nope").is_err());
    }

    #[test]
    fn profile_rejects_unknown_fields_and_cycles() {
        assert!(Profile::from_toml_str("name = \"x\"\nbogus = 1\n").is_err());

        let a = Profile::from_toml_str("name = \"a\"\nextends = \"b\"\n").unwrap();
        let b = Profile::from_toml_str("name = \"b\"\nextends = \"a\"\n").unwrap();
        let err = ResolvedProfile::resolve(&[a, b], "a").unwrap_err();
        assert!(err.to_string().contains("cycle"), "{err}");
    }

    #[test]
    fn param_resolution_order() {
        let defaults: std::collections::BTreeMap<String, toml::Value> =
            toml::from_str("[firewall]\nallowed_ports = [22]\ntrusted_interface = \"\"\n").unwrap();
        let profile_overlay: toml::Table =
            toml::from_str("[firewall]\ntrusted_interface = \"docker0\"\n").unwrap();
        let config: toml::Table =
            toml::from_str("[firewall]\ntrusted_interface = \"eth1\"\n").unwrap();

        // Config wins over profile over rule defaults.
        let params = resolve_params(&defaults, Some(&profile_overlay), &config);
        let firewall = params.get("firewall").unwrap().as_table().unwrap();
        assert_eq!(
            firewall.get("trusted_interface").unwrap().as_str(),
            Some("eth1")
        );

        // Without a config the profile overlay applies.
        let params = resolve_params(&defaults, Some(&profile_overlay), &toml::Table::new());
        let firewall = params.get("firewall").unwrap().as_table().unwrap();
        assert_eq!(
            firewall.get("trusted_interface").unwrap().as_str(),
            Some("docker0")
        );

        // With neither, rule defaults hold.
        let params = resolve_params(&defaults, None, &toml::Table::new());
        let firewall = params.get("firewall").unwrap().as_table().unwrap();
        assert_eq!(
            firewall.get("trusted_interface").unwrap().as_str(),
            Some("")
        );
    }
}
