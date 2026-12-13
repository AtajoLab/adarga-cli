// SPDX-License-Identifier: Apache-2.0
//! adarga-core: the rule engine behind the `adarga` hardening CLI.

pub mod rule;

pub use rule::{
    Action, Apply, Audit, Check, CommandExpect, FailurePolicy, Packages, Refs, Rule, RuleError,
    Severity, Validate, ValidateMode, RULE_SCHEMA_VERSION,
};
