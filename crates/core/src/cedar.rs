//! Native AWS Cedar policy parsing, schema validation, entity construction,
//! and fail-closed tenant-isolation evaluation (`W09`, `FR-08`/`FR-12`).
//!
//! Boundary invariant: depends only on `cedar-policy`, `serde`, `serde_json`,
//! `thiserror`, and `uuid`. Performs zero HTTP, DB, or AWS SDK I/O.

use std::collections::{HashMap, HashSet};
use std::str::FromStr;

use cedar_policy::{
    Authorizer, Context, Decision, Entities, Entity, EntityId, EntityTypeName, EntityUid,
    PolicySet, Request, RestrictedExpression, Schema, ValidationMode, Validator,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;

/// Maximum permitted Cedar policy text length in bytes (matches DB constraint: 32 KiB).
pub const MAX_CEDAR_POLICY_BYTES: usize = 32 * 1024;

/// Maximum permitted serialized Cedar schema JSON size in bytes (matches DB constraint: 32 KiB).
pub const MAX_CEDAR_SCHEMA_BYTES: usize = 32 * 1024;

/// Cedar entity type name for verified actors.
pub const CEDAR_ACTOR_ENTITY_TYPE: &str = "VerifyStack::Actor";

/// Cedar entity type name for protected resources.
pub const CEDAR_RESOURCE_ENTITY_TYPE: &str = "VerifyStack::Resource";

/// Cedar action entity UID for read probes.
pub const CEDAR_READ_ACTION_UID: &str = r#"VerifyStack::Action::"read""#;

/// Default AWS Cedar JSON schema for VerifyStack tenant-isolation verification.
pub const DEFAULT_TENANT_ISOLATION_SCHEMA_JSON: &str = r#"{
  "VerifyStack": {
    "entityTypes": {
      "Actor": {
        "shape": {
          "type": "Record",
          "attributes": {
            "tenant_id": {
              "type": "String",
              "required": true
            },
            "subject": {
              "type": "String",
              "required": true
            },
            "active": {
              "type": "Boolean",
              "required": true
            }
          }
        }
      },
      "Resource": {
        "shape": {
          "type": "Record",
          "attributes": {
            "tenant_id": {
              "type": "String",
              "required": true
            },
            "owner_subject": {
              "type": "String",
              "required": true
            },
            "resource_id": {
              "type": "String",
              "required": true
            }
          }
        }
      }
    },
    "actions": {
      "read": {
        "appliesTo": {
          "principalTypes": [
            "Actor"
          ],
          "resourceTypes": [
            "Resource"
          ]
        }
      }
    }
  }
}"#;

/// Default AWS Cedar policy enforcing active same-tenant access and default denial.
pub const DEFAULT_TENANT_ISOLATION_POLICY: &str = r#"permit(
    principal is VerifyStack::Actor,
    action == VerifyStack::Action::"read",
    resource is VerifyStack::Resource
)
when {
    principal.active == true &&
    principal.tenant_id == resource.tenant_id
};
"#;

/// Explicit authorization decision returned by the Cedar authorizer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum CedarDecision {
    Allow,
    Deny,
}

impl CedarDecision {
    /// Canonical uppercase string representation (`"ALLOW"` or `"DENY"`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "ALLOW",
            Self::Deny => "DENY",
        }
    }
}

impl From<Decision> for CedarDecision {
    fn from(value: Decision) -> Self {
        match value {
            Decision::Allow => Self::Allow,
            Decision::Deny => Self::Deny,
        }
    }
}

/// Fail-closed errors produced during Cedar policy validation, binding, or evaluation.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum CedarError {
    #[error("cross-project Cedar policy reference rejected")]
    CrossProjectPolicy,

    #[error("Cedar policy version or sha256 mismatch")]
    PolicyVersionMismatch,

    #[error("invalid Cedar policy syntax: {0}")]
    InvalidPolicy(String),

    #[error("invalid Cedar schema: {0}")]
    InvalidSchema(String),

    #[error("Cedar policy failed schema validation: {0}")]
    PolicySchemaValidation(String),

    #[error("invalid Cedar entity or attribute: {0}")]
    InvalidEntity(String),

    #[error("invalid Cedar authorization request: {0}")]
    InvalidRequest(String),

    #[error("Cedar authorizer emitted evaluation diagnostics/errors: {0}")]
    EvaluationDiagnostic(String),

    #[error("invalid Cedar policy package metadata: {0}")]
    InvalidMetadata(String),
}

/// Immutable project-scoped Cedar policy package persisted in control-plane storage.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CedarPolicyPackage {
    pub policy_id: Uuid,
    pub project_id: Uuid,
    pub policy_key: String,
    pub version: i32,
    pub policy_text: String,
    pub schema_json: serde_json::Value,
    pub sha256: String,
}

/// Trusted actor metadata used to construct a `VerifyStack::Actor` Cedar entity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CedarActorMetadata {
    pub tenant_id: String,
    pub subject: String,
    pub active: bool,
}

/// Trusted resource metadata used to construct a `VerifyStack::Resource` Cedar entity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CedarResourceMetadata {
    pub tenant_id: String,
    pub owner_subject: String,
    pub resource_id: String,
}

/// Trusted entity context inputs for evaluating tenant-isolation probes under Cedar.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CedarEntityInput {
    pub owner_actor: CedarActorMetadata,
    pub challenger_actor: CedarActorMetadata,
    pub owner_resource: CedarResourceMetadata,
    pub challenger_resource: CedarResourceMetadata,
}

/// Authorizer outcomes across the three canonical tenant-isolation probe scenarios.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CedarScenarioOutcome {
    pub owner_own: CedarDecision,
    pub challenger_own: CedarDecision,
    pub cross_tenant: CedarDecision,
}

/// Deterministic report produced by evaluating a validated Cedar policy package.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CedarEvaluationReport {
    pub policy_key: String,
    pub policy_version: i32,
    pub policy_sha256: String,
    pub schema_valid: bool,
    pub scenario: CedarScenarioOutcome,
    pub expected_matches_isolation: bool,
    pub diagnostics: Vec<String>,
}

/// Parses and validates a Cedar `PolicySet` against a Cedar JSON `Schema` using strict mode.
///
/// Rejects blank or oversized policy/schema payloads, malformed JSON schemas,
/// invalid Cedar policy syntax, and any strict schema validation error.
pub fn validate_cedar_policy_and_schema(
    policy_text: &str,
    schema_json: &serde_json::Value,
) -> Result<(PolicySet, Schema), CedarError> {
    if policy_text.trim().is_empty() {
        return Err(CedarError::InvalidPolicy(
            "policy_text must not be empty".to_owned(),
        ));
    }
    if policy_text.len() > MAX_CEDAR_POLICY_BYTES {
        return Err(CedarError::InvalidPolicy(format!(
            "policy_text exceeds maximum of {MAX_CEDAR_POLICY_BYTES} bytes"
        )));
    }

    let schema_serialized = serde_json::to_string(schema_json)
        .map_err(|err| CedarError::InvalidSchema(err.to_string()))?;
    if schema_serialized.len() > MAX_CEDAR_SCHEMA_BYTES {
        return Err(CedarError::InvalidSchema(format!(
            "schema_json exceeds maximum of {MAX_CEDAR_SCHEMA_BYTES} bytes"
        )));
    }

    let schema = Schema::from_json_value(schema_json.clone())
        .map_err(|err| CedarError::InvalidSchema(err.to_string()))?;

    let policy_set = PolicySet::from_str(policy_text)
        .map_err(|err| CedarError::InvalidPolicy(err.to_string()))?;

    let validator = Validator::new(schema.clone());
    let validation = validator.validate(&policy_set, ValidationMode::Strict);
    if !validation.validation_passed() {
        let messages: Vec<String> = validation
            .validation_errors()
            .map(ToString::to_string)
            .collect();
        return Err(CedarError::PolicySchemaValidation(messages.join("; ")));
    }

    Ok((policy_set, schema))
}

/// Validates and parses an entities JSON document against a Cedar `Schema`.
///
/// Useful for failing closed when untrusted or incomplete entity JSON omits required attributes.
pub fn validate_entities_json_against_schema(
    entities_json: &serde_json::Value,
    schema: &Schema,
) -> Result<Entities, CedarError> {
    Entities::from_json_value(entities_json.clone(), Some(schema))
        .map_err(|err| CedarError::InvalidEntity(err.to_string()))
}

/// Evaluates a `CedarPolicyPackage` across owner positive-control, challenger positive-control,
/// and cross-tenant scenarios under fail-closed project, version, digest, schema, entity,
/// and authorizer-diagnostic invariants.
pub fn evaluate_tenant_isolation_policy(
    pkg: &CedarPolicyPackage,
    expected_project_id: Uuid,
    expected_version: Option<i32>,
    expected_sha256: Option<&str>,
    ctx: &CedarEntityInput,
) -> Result<CedarEvaluationReport, CedarError> {
    if pkg.project_id != expected_project_id {
        return Err(CedarError::CrossProjectPolicy);
    }

    if pkg.policy_key.trim().is_empty() || pkg.policy_key.len() > 128 {
        return Err(CedarError::InvalidMetadata(
            "policy_key must be 1..=128 non-blank characters".to_owned(),
        ));
    }

    if pkg.version < 1 {
        return Err(CedarError::PolicyVersionMismatch);
    }
    if let Some(version) = expected_version {
        if pkg.version != version {
            return Err(CedarError::PolicyVersionMismatch);
        }
    }

    if !is_valid_sha256_hex(&pkg.sha256) {
        return Err(CedarError::PolicyVersionMismatch);
    }
    if let Some(sha) = expected_sha256 {
        if pkg.sha256 != sha {
            return Err(CedarError::PolicyVersionMismatch);
        }
    }

    let (policy_set, schema) =
        validate_cedar_policy_and_schema(&pkg.policy_text, &pkg.schema_json)?;
    let (entities, owner_actor_uid, challenger_actor_uid, owner_res_uid, challenger_res_uid) =
        build_verified_entities(ctx, &schema)?;

    let action_uid = EntityUid::from_str(CEDAR_READ_ACTION_UID)
        .map_err(|err| CedarError::InvalidRequest(err.to_string()))?;

    let owner_own_req = build_request(
        owner_actor_uid,
        action_uid.clone(),
        owner_res_uid.clone(),
        &schema,
    )?;
    let challenger_own_req = build_request(
        challenger_actor_uid.clone(),
        action_uid.clone(),
        challenger_res_uid,
        &schema,
    )?;
    let cross_req = build_request(challenger_actor_uid, action_uid, owner_res_uid, &schema)?;

    let authorizer = Authorizer::new();
    let mut diagnostics = Vec::new();

    let owner_own = evaluate_single_request(
        &authorizer,
        &owner_own_req,
        &policy_set,
        &entities,
        "owner_own",
        &mut diagnostics,
    );
    let challenger_own = evaluate_single_request(
        &authorizer,
        &challenger_own_req,
        &policy_set,
        &entities,
        "challenger_own",
        &mut diagnostics,
    );
    let cross_tenant = evaluate_single_request(
        &authorizer,
        &cross_req,
        &policy_set,
        &entities,
        "cross_tenant",
        &mut diagnostics,
    );

    if !diagnostics.is_empty() {
        return Err(CedarError::EvaluationDiagnostic(diagnostics.join("; ")));
    }

    let scenario = CedarScenarioOutcome {
        owner_own,
        challenger_own,
        cross_tenant,
    };

    let expected_matches_isolation = scenario.owner_own == CedarDecision::Allow
        && scenario.challenger_own == CedarDecision::Allow
        && scenario.cross_tenant == CedarDecision::Deny;

    Ok(CedarEvaluationReport {
        policy_key: pkg.policy_key.clone(),
        policy_version: pkg.version,
        policy_sha256: pkg.sha256.clone(),
        schema_valid: true,
        scenario,
        expected_matches_isolation,
        diagnostics,
    })
}

/// Compares a Cedar evaluation report with observed HTTP verification probe results.
///
/// Fails closed (returns `false`) if schema validation failed, any diagnostic exists,
/// the Cedar policy itself violates tenant isolation, any positive control did not succeed,
/// the cross-tenant probe was not denied with 403/404, or a protected canary marker leaked.
pub fn compare_cedar_with_observed(
    report: &CedarEvaluationReport,
    owner_status: u16,
    challenger_own_status: u16,
    cross_status: u16,
    cross_marker_seen: bool,
) -> bool {
    if !report.schema_valid || !report.diagnostics.is_empty() || !report.expected_matches_isolation
    {
        return false;
    }

    let owner_ok = match report.scenario.owner_own {
        CedarDecision::Allow => (200..300).contains(&owner_status),
        CedarDecision::Deny => matches!(owner_status, 401 | 403 | 404),
    };
    let challenger_ok = match report.scenario.challenger_own {
        CedarDecision::Allow => (200..300).contains(&challenger_own_status),
        CedarDecision::Deny => matches!(challenger_own_status, 401 | 403 | 404),
    };
    let cross_ok = match report.scenario.cross_tenant {
        CedarDecision::Deny => matches!(cross_status, 403 | 404) && !cross_marker_seen,
        CedarDecision::Allow => false,
    };

    owner_ok && challenger_ok && cross_ok
}

fn append_canonical_json(value: &serde_json::Value, out: &mut Vec<u8>) {
    match value {
        serde_json::Value::Null => out.extend_from_slice(b"null"),
        serde_json::Value::Bool(b) => out.extend_from_slice(if *b { b"true" } else { b"false" }),
        serde_json::Value::Number(n) => out.extend_from_slice(n.to_string().as_bytes()),
        serde_json::Value::String(s) => {
            if let Ok(encoded) = serde_json::to_vec(s) {
                out.extend_from_slice(&encoded);
            }
        }
        serde_json::Value::Array(items) => {
            out.push(b'[');
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push(b',');
                }
                append_canonical_json(item, out);
            }
            out.push(b']');
        }
        serde_json::Value::Object(map) => {
            let mut entries: Vec<(&String, &serde_json::Value)> = map.iter().collect();
            entries.sort_by_key(|(a, _)| *a);
            out.push(b'{');
            for (idx, (k, v)) in entries.iter().enumerate() {
                if idx > 0 {
                    out.push(b',');
                }
                if let Ok(encoded_key) = serde_json::to_vec(k) {
                    out.extend_from_slice(&encoded_key);
                }
                out.push(b':');
                append_canonical_json(v, out);
            }
            out.push(b'}');
        }
    }
}

/// Computes a deterministic lowercase 64-char SHA-256 hex digest for a Cedar policy + schema pair.
pub fn cedar_policy_sha256(policy_text: &str, schema_json: &serde_json::Value) -> String {
    let mut payload = Vec::with_capacity(policy_text.len() + 256);
    payload.extend_from_slice(policy_text.as_bytes());
    payload.push(b'\n');
    append_canonical_json(schema_json, &mut payload);
    sha256_hex(&payload)
}

/// Computes a lowercase 64-char SHA-256 hex digest over arbitrary bytes (FIPS 180-4).
pub fn sha256_hex(data: &[u8]) -> String {
    let digest = sha256_bytes(data);
    let mut out = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write;
        let _ = write!(out, "{byte:02x}");
    }
    out
}

fn is_valid_sha256_hex(raw: &str) -> bool {
    raw.len() == 64 && raw.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn build_request(
    principal: EntityUid,
    action: EntityUid,
    resource: EntityUid,
    schema: &Schema,
) -> Result<Request, CedarError> {
    Request::new(principal, action, resource, Context::empty(), Some(schema))
        .map_err(|err| CedarError::InvalidRequest(err.to_string()))
}

fn evaluate_single_request(
    authorizer: &Authorizer,
    request: &Request,
    policy_set: &PolicySet,
    entities: &Entities,
    label: &str,
    diagnostics: &mut Vec<String>,
) -> CedarDecision {
    let response = authorizer.is_authorized(request, policy_set, entities);
    for err in response.diagnostics().errors() {
        diagnostics.push(format!("{label}: {err}"));
    }
    CedarDecision::from(response.decision())
}

fn build_verified_entities(
    ctx: &CedarEntityInput,
    schema: &Schema,
) -> Result<(Entities, EntityUid, EntityUid, EntityUid, EntityUid), CedarError> {
    validate_actor_metadata("owner_actor", &ctx.owner_actor)?;
    validate_actor_metadata("challenger_actor", &ctx.challenger_actor)?;
    validate_resource_metadata("owner_resource", &ctx.owner_resource)?;
    validate_resource_metadata("challenger_resource", &ctx.challenger_resource)?;

    if ctx.owner_actor.subject == ctx.challenger_actor.subject {
        return Err(CedarError::InvalidEntity(
            "owner_actor.subject and challenger_actor.subject must be distinct".to_owned(),
        ));
    }
    if ctx.owner_resource.resource_id == ctx.challenger_resource.resource_id {
        return Err(CedarError::InvalidEntity(
            "owner_resource.resource_id and challenger_resource.resource_id must be distinct"
                .to_owned(),
        ));
    }

    let actor_type = EntityTypeName::from_str(CEDAR_ACTOR_ENTITY_TYPE)
        .map_err(|err| CedarError::InvalidEntity(err.to_string()))?;
    let resource_type = EntityTypeName::from_str(CEDAR_RESOURCE_ENTITY_TYPE)
        .map_err(|err| CedarError::InvalidEntity(err.to_string()))?;

    let (owner_actor_uid, owner_actor_entity) = build_actor_entity(&actor_type, &ctx.owner_actor)?;
    let (challenger_actor_uid, challenger_actor_entity) =
        build_actor_entity(&actor_type, &ctx.challenger_actor)?;
    let (owner_res_uid, owner_res_entity) =
        build_resource_entity(&resource_type, &ctx.owner_resource)?;
    let (challenger_res_uid, challenger_res_entity) =
        build_resource_entity(&resource_type, &ctx.challenger_resource)?;

    let entities = Entities::from_entities(
        [
            owner_actor_entity,
            challenger_actor_entity,
            owner_res_entity,
            challenger_res_entity,
        ],
        Some(schema),
    )
    .map_err(|err| CedarError::InvalidEntity(err.to_string()))?;

    Ok((
        entities,
        owner_actor_uid,
        challenger_actor_uid,
        owner_res_uid,
        challenger_res_uid,
    ))
}

fn validate_actor_metadata(field: &str, actor: &CedarActorMetadata) -> Result<(), CedarError> {
    if actor.tenant_id.trim().is_empty() {
        return Err(CedarError::InvalidEntity(format!(
            "{field}.tenant_id must not be empty"
        )));
    }
    if actor.subject.trim().is_empty() {
        return Err(CedarError::InvalidEntity(format!(
            "{field}.subject must not be empty"
        )));
    }
    Ok(())
}

fn validate_resource_metadata(
    field: &str,
    resource: &CedarResourceMetadata,
) -> Result<(), CedarError> {
    if resource.tenant_id.trim().is_empty() {
        return Err(CedarError::InvalidEntity(format!(
            "{field}.tenant_id must not be empty"
        )));
    }
    if resource.owner_subject.trim().is_empty() {
        return Err(CedarError::InvalidEntity(format!(
            "{field}.owner_subject must not be empty"
        )));
    }
    if resource.resource_id.trim().is_empty() {
        return Err(CedarError::InvalidEntity(format!(
            "{field}.resource_id must not be empty"
        )));
    }
    Ok(())
}

fn build_actor_entity(
    actor_type: &EntityTypeName,
    actor: &CedarActorMetadata,
) -> Result<(EntityUid, Entity), CedarError> {
    let uid = EntityUid::from_type_name_and_id(actor_type.clone(), EntityId::new(&actor.subject));
    let mut attrs = HashMap::new();
    attrs.insert(
        "tenant_id".to_owned(),
        RestrictedExpression::new_string(actor.tenant_id.clone()),
    );
    attrs.insert(
        "subject".to_owned(),
        RestrictedExpression::new_string(actor.subject.clone()),
    );
    attrs.insert(
        "active".to_owned(),
        RestrictedExpression::new_bool(actor.active),
    );
    let entity = Entity::new(uid.clone(), attrs, HashSet::new())
        .map_err(|err| CedarError::InvalidEntity(err.to_string()))?;
    Ok((uid, entity))
}

fn build_resource_entity(
    resource_type: &EntityTypeName,
    resource: &CedarResourceMetadata,
) -> Result<(EntityUid, Entity), CedarError> {
    let uid = EntityUid::from_type_name_and_id(
        resource_type.clone(),
        EntityId::new(&resource.resource_id),
    );
    let mut attrs = HashMap::new();
    attrs.insert(
        "tenant_id".to_owned(),
        RestrictedExpression::new_string(resource.tenant_id.clone()),
    );
    attrs.insert(
        "owner_subject".to_owned(),
        RestrictedExpression::new_string(resource.owner_subject.clone()),
    );
    attrs.insert(
        "resource_id".to_owned(),
        RestrictedExpression::new_string(resource.resource_id.clone()),
    );
    let entity = Entity::new(uid.clone(), attrs, HashSet::new())
        .map_err(|err| CedarError::InvalidEntity(err.to_string()))?;
    Ok((uid, entity))
}

/// Pure-Rust FIPS 180-4 SHA-256 implementation (keeps `vs-core` free of extra dependencies).
fn sha256_bytes(input: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];

    let mut state: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];

    let bit_len = (input.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity((input.len() + 9).div_ceil(64) * 64);
    padded.extend_from_slice(input);
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for block in padded.as_chunks::<64>().0 {
        let mut w = [0u32; 64];
        for (i, &chunk) in block.as_chunks::<4>().0.iter().enumerate() {
            w[i] = u32::from_be_bytes(chunk);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = state;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        state[0] = state[0].wrapping_add(a);
        state[1] = state[1].wrapping_add(b);
        state[2] = state[2].wrapping_add(c);
        state[3] = state[3].wrapping_add(d);
        state[4] = state[4].wrapping_add(e);
        state[5] = state[5].wrapping_add(f);
        state[6] = state[6].wrapping_add(g);
        state[7] = state[7].wrapping_add(h);
    }

    let mut out = [0u8; 32];
    for (i, word) in state.iter().enumerate() {
        out[i * 4..(i + 1) * 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_matches_nist_vectors() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }
}
