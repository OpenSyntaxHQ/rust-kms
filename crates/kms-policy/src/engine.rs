use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::path::{PathError, resource_matches, validate_resource_pattern};

/// Errors raised while parsing or validating declarative TOML policies.
#[derive(Debug, Error)]
pub enum PolicyError {
    #[error("TOML policy parse error: {0}")]
    Toml(#[from] toml::de::Error),

    #[error("unsupported policy_version {0} (expected 1)")]
    UnsupportedVersion(u32),

    #[error("invalid policy `{0}`")]
    InvalidPolicy(String),

    #[error("invalid transport condition `{0}` (expected ipc-only, mtls-only, or any)")]
    InvalidTransport(String),

    #[error("invalid resource pattern: {0}")]
    InvalidPattern(#[from] PathError),

    #[error("duplicate policy name `{0}`")]
    DuplicatePolicy(String),
}

/// Effect of a policy rule. Explicit `Deny` always overrides `Allow`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RuleEffect {
    Allow,
    Deny,
}

/// Optional ABAC conditions attached to a policy rule.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleConditions {
    /// Allowed values: `None`, `Some("ipc-only")`, `Some("mtls-only")`, `Some("any")`.
    pub transport: Option<String>,
    /// Required keys in caller `EncryptionContext` (values must be non-empty/non-whitespace).
    #[serde(default)]
    pub require_encryption_context_keys: Vec<String>,
    /// Requires a short-lived step-up MFA approval token for this rule.
    #[serde(default)]
    pub step_up_mfa: bool,
}

/// Single rule inside a declarative [`PolicyDoc`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyRule {
    pub effect: RuleEffect,
    pub resources: Vec<String>,
    pub actions: Vec<String>,
    #[serde(default)]
    pub conditions: RuleConditions,
}

/// GitOps-friendly declarative TOML policy document (`policies/*.toml`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyDoc {
    pub policy_version: u32,
    pub name: String,
    pub principals: Vec<String>,
    #[serde(default)]
    pub rules: Vec<PolicyRule>,
}

impl PolicyDoc {
    /// Parses and validates a policy document from TOML text.
    pub fn from_toml_str(src: &str) -> Result<Self, PolicyError> {
        let doc: Self = toml::from_str(src)?;
        doc.validate()?;
        Ok(doc)
    }

    /// Validates all semantic invariants on a policy document (fail-closed).
    pub fn validate(&self) -> Result<(), PolicyError> {
        if self.policy_version != 1 {
            return Err(PolicyError::UnsupportedVersion(self.policy_version));
        }
        if self.name.trim().is_empty() || self.principals.is_empty() {
            return Err(PolicyError::InvalidPolicy(self.name.clone()));
        }
        if self.principals.iter().any(|p| p.trim().is_empty()) {
            return Err(PolicyError::InvalidPolicy(format!(
                "{}: principal must not be empty",
                self.name
            )));
        }
        if self.rules.is_empty() {
            return Err(PolicyError::InvalidPolicy(format!(
                "{}: rules must not be empty",
                self.name
            )));
        }
        for (idx, rule) in self.rules.iter().enumerate() {
            if rule.resources.is_empty() || rule.resources.iter().any(|r| r.trim().is_empty()) {
                return Err(PolicyError::InvalidPolicy(format!(
                    "{}[{idx}]: resources must be non-empty",
                    self.name
                )));
            }
            for pat in &rule.resources {
                validate_resource_pattern(pat)?;
            }
            if rule.actions.is_empty() || rule.actions.iter().any(|a| a.trim().is_empty()) {
                return Err(PolicyError::InvalidPolicy(format!(
                    "{}[{idx}]: actions must be non-empty",
                    self.name
                )));
            }
            match rule.conditions.transport.as_deref() {
                None | Some("ipc-only") | Some("mtls-only") | Some("any") => {}
                Some(other) => return Err(PolicyError::InvalidTransport(other.to_string())),
            }
            if rule
                .conditions
                .require_encryption_context_keys
                .iter()
                .any(|k| k.trim().is_empty())
            {
                return Err(PolicyError::InvalidPolicy(format!(
                    "{}[{idx}]: require_encryption_context_keys entries must not be empty",
                    self.name
                )));
            }
        }
        Ok(())
    }
}

/// Validates a full set of policies: checks each document individually and rejects duplicate
/// policy names.
pub fn validate_policy_set(policies: &[PolicyDoc]) -> Result<(), PolicyError> {
    let mut seen_names: BTreeSet<&str> = BTreeSet::new();
    for doc in policies {
        doc.validate()?;
        if !seen_names.insert(doc.name.trim()) {
            return Err(PolicyError::DuplicatePolicy(doc.name.clone()));
        }
    }
    Ok(())
}

/// Request attributes passed into the pure-logic deny-by-default policy evaluator.
#[derive(Debug, Clone)]
pub struct EvalRequest<'a> {
    pub principal: &'a str,
    pub transport: &'a str, // "ipc" | "mtls"
    pub action: &'a str,
    pub resource: &'a str,
    pub encryption_context: &'a BTreeMap<String, String>,
    pub has_step_up: bool,
}

/// Final authorization decision returned by [`evaluate_policies`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvalDecision {
    pub allowed: bool,
    pub matched_rule: Option<String>,
    pub step_up_required: bool,
    pub reason: String,
}

fn action_matches(pattern: &str, action: &str) -> bool {
    if pattern == "*" {
        return true;
    }
    if let Some(prefix) = pattern.strip_suffix('*') {
        return action.starts_with(prefix);
    }
    pattern == action
}

/// Indicates whether any collection rule can allow an entry with no step-up or context.
pub fn has_collection_grant(
    policies: &[PolicyDoc],
    principal: &str,
    transport: &str,
    action: &str,
) -> bool {
    policies.iter().any(|policy| {
        policy.principals.iter().any(|p| p == "*" || p == principal)
            && policy.rules.iter().any(|rule| {
                rule.effect == RuleEffect::Allow
                    && rule
                        .actions
                        .iter()
                        .any(|pattern| action_matches(pattern, action))
                    && !rule.conditions.step_up_mfa
                    && rule.conditions.require_encryption_context_keys.is_empty()
                    && transport_matches(&rule.conditions, transport)
            })
    })
}

fn transport_matches(conditions: &RuleConditions, transport: &str) -> bool {
    match conditions.transport.as_deref() {
        None | Some("any") => true,
        Some("ipc-only") => transport == "ipc",
        Some("mtls-only") => transport == "mtls",
        _ => false,
    }
}

/// Deny-by-default RBAC/ABAC policy evaluator.
///
/// Explicit `deny` always overrides `allow`. All matching allow rules are inspected so that if
/// ANY matching allow rule sets `step_up_mfa = true`, step-up is required regardless of rule order.
pub fn evaluate_policies(policies: &[PolicyDoc], req: &EvalRequest<'_>) -> EvalDecision {
    let mut matched_allow: Option<String> = None;
    let mut step_up_rule: Option<String> = None;

    for policy in policies {
        if !policy
            .principals
            .iter()
            .any(|p| p == "*" || p == req.principal)
        {
            continue;
        }
        for (idx, rule) in policy.rules.iter().enumerate() {
            if !rule
                .resources
                .iter()
                .any(|pat| resource_matches(pat, req.resource))
            {
                continue;
            }
            if !rule
                .actions
                .iter()
                .any(|act| action_matches(act, req.action))
            {
                continue;
            }

            let rule_id = format!("{}[{idx}]", policy.name);
            if rule.effect == RuleEffect::Deny {
                return EvalDecision {
                    allowed: false,
                    matched_rule: Some(rule_id),
                    step_up_required: false,
                    reason: "matched explicit deny rule".to_string(),
                };
            }

            // Check ABAC conditions on allow rules (fail closed on unknown transport strings).
            if !transport_matches(&rule.conditions, req.transport) {
                continue;
            }
            if !rule
                .conditions
                .require_encryption_context_keys
                .iter()
                .all(|k| {
                    req.encryption_context
                        .get(k)
                        .is_some_and(|v| !v.trim().is_empty())
                })
            {
                continue;
            }

            if matched_allow.is_none() {
                matched_allow = Some(rule_id.clone());
            }
            if rule.conditions.step_up_mfa && !req.has_step_up && step_up_rule.is_none() {
                step_up_rule = Some(rule_id);
            }
        }
    }

    if let Some(rule_id) = step_up_rule {
        return EvalDecision {
            allowed: false,
            matched_rule: Some(rule_id),
            step_up_required: true,
            reason: "step-up MFA token required".to_string(),
        };
    }

    match matched_allow {
        Some(rule_id) => EvalDecision {
            allowed: true,
            matched_rule: Some(rule_id),
            step_up_required: false,
            reason: "matched allow rule".to_string(),
        },
        None => EvalDecision {
            allowed: false,
            matched_rule: None,
            step_up_required: false,
            reason: "implicit deny (no matching allow rule)".to_string(),
        },
    }
}
