// SPDX-License-Identifier: Apache-2.0
//! adarga-core: the rule engine behind the `adarga` hardening CLI.

pub mod config;
pub mod render;
pub mod rule;
pub mod system;

pub use config::{
    deep_merge, load_config_table, resolve_params, ConfigError, Profile, ResolvedProfile,
};
pub use render::{render, render_when, RenderError};
pub use rule::{
    Action, Apply, Audit, Check, CommandExpect, FailurePolicy, Packages, Refs, Rule, RuleError,
    Severity, Validate, ValidateMode, RULE_SCHEMA_VERSION,
};
pub use system::{
    CommandOutput, FileOwner, LockHandle, MockFile, MockSystem, RealSystem, System, SystemError,
};
