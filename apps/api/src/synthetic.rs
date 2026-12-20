use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs;
use std::path::Path;
use std::time::Instant;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sqlx::{PgPool, Row};
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use vs_core::{
    evaluate, ActorIdentityObservation, ContextObservation, ContextSnapshot, ExecutionPlan,
    ProbeKind, ProbeObservation, RunObservations, TenantIsolationRule, TransportFailureKind,
    VerificationOutcome,
};
use vs_evidence::{canonical_rule_and_hash, canonicalize_serializable, sha256_hex};

use crate::config::ApiAppEnv;
use crate::db::{sanitize_sqlx_error, DbConfig, DbProfile};

const BATCH_ROWS: usize = 10_000;
pub const DEFAULT_SEED: u64 = 0x5EED_57AC_0005_0001;

/// Supported synthetic dataset scales (`W05.EXT` Section 7).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DatasetSize {
    Small,
    Dev,
    Integration,
    Scale,
    Stress,
}

impl DatasetSize {
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "small" | "1k" | "1000" => Ok(Self::Small),
            "dev" | "development" | "10k" | "10000" => Ok(Self::Dev),
            "integration" | "100k" | "100000" => Ok(Self::Integration),
            "scale" | "1m" | "1000000" => Ok(Self::Scale),
            "stress" | "5m" | "5000000" => Ok(Self::Stress),
            other => Err(format!(
                "unsupported dataset size '{other}' (expected small|dev|integration|scale|stress)"
            )),
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Small => "small",
            Self::Dev => "dev",
            Self::Integration => "integration",
            Self::Scale => "scale",
            Self::Stress => "stress",
        }
    }

    pub fn counts(self) -> DatasetCounts {
        match self {
            Self::Small => DatasetCounts {
                orgs: 2,
                users: 20,
                org_memberships: 25,
                projects: 10,
                project_memberships: 30,
                target_versions: 20,
                actor_versions: 40,
                rules: 25,
                rule_versions: 50,
                deployments: 40,
                runs: 96,
                probe_observations: 460,
                run_results: 92,
                audit_events: 86,
                ci_tokens: 4,
            },
            Self::Dev => DatasetCounts {
                orgs: 5,
                users: 50,
                org_memberships: 65,
                projects: 25,
                project_memberships: 120,
                target_versions: 50,
                actor_versions: 100,
                rules: 100,
                rule_versions: 200,
                deployments: 160,
                runs: 1_200,
                probe_observations: 5_520,
                run_results: 1_190,
                audit_events: 1_205,
                ci_tokens: 10,
            },
            Self::Integration => DatasetCounts {
                orgs: 20,
                users: 400,
                org_memberships: 500,
                projects: 200,
                project_memberships: 1_000,
                target_versions: 400,
                actor_versions: 800,
                rules: 1_000,
                rule_versions: 2_000,
                deployments: 1_600,
                runs: 12_000,
                probe_observations: 56_000,
                run_results: 11_980,
                audit_events: 12_020,
                ci_tokens: 80,
            },
            Self::Scale => DatasetCounts {
                orgs: 100,
                users: 2_000,
                org_memberships: 2_500,
                projects: 1_000,
                project_memberships: 5_000,
                target_versions: 2_000,
                actor_versions: 4_000,
                rules: 5_000,
                rule_versions: 10_000,
                deployments: 8_000,
                runs: 120_000,
                probe_observations: 600_000,
                run_results: 119_970,
                audit_events: 120_030,
                ci_tokens: 400,
            },
            Self::Stress => DatasetCounts {
                orgs: 500,
                users: 10_000,
                org_memberships: 12_500,
                projects: 5_000,
                project_memberships: 25_000,
                target_versions: 10_000,
                actor_versions: 20_000,
                rules: 25_000,
                rule_versions: 50_000,
                deployments: 40_000,
                runs: 600_000,
                probe_observations: 3_000_000,
                run_results: 599_970,
                audit_events: 600_030,
                ci_tokens: 2_000,
            },
        }
    }
}

/// Primary entity counts matching the W05.EXT baseline distribution (`1,000,000` at `Scale`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct DatasetCounts {
    pub orgs: usize,
    pub users: usize,
    pub org_memberships: usize,
    pub projects: usize,
    pub project_memberships: usize,
    pub target_versions: usize,
    pub actor_versions: usize,
    pub rules: usize,
    pub rule_versions: usize,
    pub deployments: usize,
    pub runs: usize,
    pub probe_observations: usize,
    pub run_results: usize,
    pub audit_events: usize,
    pub ci_tokens: usize,
}

impl DatasetCounts {
    pub const fn total_primary(self) -> usize {
        self.orgs
            + self.users
            + self.org_memberships
            + self.projects
            + self.project_memberships
            + self.target_versions
            + self.actor_versions
            + self.rules
            + self.rule_versions
            + self.deployments
            + self.runs
            + self.probe_observations
            + self.run_results
            + self.audit_events
            + self.ci_tokens
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutcomeMix {
    pub pass_pct: u32,
    pub fail_pct: u32,
    pub inconclusive_pct: u32,
    pub error_pct: u32,
}

impl Default for OutcomeMix {
    fn default() -> Self {
        Self {
            pass_pct: 70,
            fail_pct: 15,
            inconclusive_pct: 10,
            error_pct: 5,
        }
    }
}

impl OutcomeMix {
    pub fn validate(self) -> Result<(), String> {
        let sum = self.pass_pct + self.fail_pct + self.inconclusive_pct + self.error_pct;
        if sum != 100 {
            return Err(format!(
                "outcome mix percentages must sum to 100 (got {sum})"
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GeneratorConfig {
    pub size: DatasetSize,
    pub seed: u64,
    pub outcome_mix: OutcomeMix,
    pub dry_run: bool,
    pub run_analyze: bool,
    pub explicit_synthetic_env: bool,
    pub allow_remote_dev: bool,
    pub batch_size: usize,
}

impl Default for GeneratorConfig {
    fn default() -> Self {
        Self {
            size: DatasetSize::Dev,
            seed: DEFAULT_SEED,
            outcome_mix: OutcomeMix::default(),
            dry_run: false,
            run_analyze: true,
            explicit_synthetic_env: false,
            allow_remote_dev: false,
            batch_size: BATCH_ROWS,
        }
    }
}

/// Parses bounded `fixtures/synthetic/dataset_config.toml` without external TOML crate dependencies.
pub fn load_dataset_config_toml(path: &Path) -> Result<GeneratorConfig, String> {
    let raw =
        fs::read_to_string(path).map_err(|e| format!("failed reading {}: {e}", path.display()))?;
    let mut kv = BTreeMap::new();
    for line in raw.lines() {
        let clean = line.split('#').next().unwrap_or("").trim();
        if clean.is_empty() || clean.starts_with('[') {
            continue;
        }
        if let Some((k, v)) = clean.split_once('=') {
            let val = v.trim().trim_matches('"').trim_matches('\'').to_owned();
            kv.insert(k.trim().to_owned(), val);
        }
    }

    let mut cfg = GeneratorConfig::default();
    if let Some(s) = kv.get("size") {
        cfg.size = DatasetSize::parse(s)?;
    }
    if let Some(s) = kv.get("seed") {
        cfg.seed = s.parse::<u64>().map_err(|e| format!("invalid seed: {e}"))?;
    }
    if let Some(s) = kv.get("pass_pct") {
        cfg.outcome_mix.pass_pct = s.parse().map_err(|e| format!("invalid pass_pct: {e}"))?;
    }
    if let Some(s) = kv.get("fail_pct") {
        cfg.outcome_mix.fail_pct = s.parse().map_err(|e| format!("invalid fail_pct: {e}"))?;
    }
    if let Some(s) = kv.get("inconclusive_pct") {
        cfg.outcome_mix.inconclusive_pct = s
            .parse()
            .map_err(|e| format!("invalid inconclusive_pct: {e}"))?;
    }
    if let Some(s) = kv.get("error_pct") {
        cfg.outcome_mix.error_pct = s.parse().map_err(|e| format!("invalid error_pct: {e}"))?;
    }
    if let Some(s) = kv.get("batch_size") {
        cfg.batch_size = s
            .parse::<usize>()
            .map_err(|e| format!("invalid batch_size: {e}"))?
            .clamp(100, 25_000);
    }
    cfg.outcome_mix.validate()?;
    Ok(cfg)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IngestionReport {
    pub size: String,
    pub seed: u64,
    pub dry_run: bool,
    pub counts: DatasetCounts,
    pub auxiliary_target_approvals: usize,
    pub auxiliary_rule_approvals: usize,
    pub duration_ms: f64,
    pub records_per_sec: f64,
    pub db_size_bytes: i64,
    pub table_size_bytes: i64,
    pub index_size_bytes: i64,
    pub failed_insertions: usize,
    pub validation: ValidationSummary,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ValidationSummary {
    pub primary_total_observed: i64,
    pub orphan_fk_violations: i64,
    pub pass_with_violation_rows: i64,
    pub synthetic_signed_rows: i64,
    pub outcome_pass_count: i64,
    pub outcome_fail_count: i64,
    pub outcome_inconclusive_count: i64,
    pub outcome_error_count: i64,
    pub queued_count: i64,
    pub running_count: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CleanupReport {
    pub deleted_runs: u64,
    pub deleted_observations: u64,
    pub deleted_results: u64,
    pub deleted_audit_events: u64,
    pub deleted_orgs: u64,
    pub remaining_non_synthetic_orgs: i64,
    pub remaining_non_synthetic_runs: i64,
}

/// Deterministic SplitMix64 PRNG for repeatable synthetic data generation (`W05.EXT` Section 5).
#[derive(Debug, Clone)]
pub struct SplitMix64 {
    state: u64,
}

impl SplitMix64 {
    pub const fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    pub fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    pub fn next_usize(&mut self, bound: usize) -> usize {
        if bound <= 1 {
            return 0;
        }
        (self.next_u64() % (bound as u64)) as usize
    }
}

/// Deterministic UUIDv4 generator keyed by domain tag + seed + index (zero randomness collisions).
pub fn det_uuid(seed: u64, domain: u64, index: u64) -> Uuid {
    let mut prng =
        SplitMix64::new(seed ^ domain.wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ index.wrapping_add(1));
    let hi = prng.next_u64();
    let lo = prng.next_u64();
    let mut bytes = [0u8; 16];
    bytes[..8].copy_from_slice(&hi.to_be_bytes());
    bytes[8..].copy_from_slice(&lo.to_be_bytes());
    bytes[6] = (bytes[6] & 0x0f) | 0x40; // UUID version 4
    bytes[8] = (bytes[8] & 0x3f) | 0x80; // RFC 4122 variant
    Uuid::from_bytes(bytes)
}

/// Enforces mandatory Section 16 safety boundaries before seeding or cleaning synthetic data.
pub fn ensure_synthetic_env_safe(
    db: &DbConfig,
    explicit_synthetic_env: bool,
    allow_remote_dev: bool,
) -> Result<(), String> {
    if !explicit_synthetic_env {
        return Err(
            "refused: synthetic generator requires explicit --allow-synthetic or VERIFYSTACK_SYNTHETIC_ENV=1".to_owned(),
        );
    }
    if db.app_env != ApiAppEnv::Local {
        return Err(format!(
            "refused: APP_ENV={} is disallowed for synthetic seeding (APP_ENV=local required)",
            db.app_env.as_str()
        ));
    }
    if db.profile == DbProfile::Rds {
        return Err("refused: DB_PROFILE=rds / AWS production target disallowed".to_owned());
    }
    let host = db
        .database_url
        .host()
        .unwrap_or_default()
        .to_ascii_lowercase();
    if host.contains("prod") || host.contains("rds.amazonaws.com") {
        return Err(format!(
            "refused: host '{host}' rejected by synthetic production safety guard"
        ));
    }
    let is_loopback = matches!(host.as_str(), "127.0.0.1" | "localhost" | "::1");
    if !is_loopback && !allow_remote_dev {
        return Err(format!(
            "refused: non-loopback host '{host}' requires explicit --allow-remote-dev"
        ));
    }
    Ok(())
}

/// Validated canonical rule & pre-evaluated `vs_core::evaluate` outcome templates.
struct OutcomeArchetypes {
    rule_json_str: String,
    rule_canon_bytes: Vec<u8>,
    rule_sha256: String,
    plan_hash: String,
    pass_obs_json: [String; 5],
    fail_obs_json: [String; 5],
    inconclusive_obs_json: [String; 5],
    error_full_obs_json: [String; 5],
    error_partial_obs_json: [String; 3],
    pass_ev_template: String,
    fail_ev_template: String,
    inc_ev_template: String,
    err_ev_template: String,
    pass_reason: String,
    fail_reason: String,
    inc_reason: String,
    err_reason: String,
}

impl OutcomeArchetypes {
    fn build() -> Result<Self, String> {
        let rule_raw = serde_json::to_vec(&json!({
            "schema_version": 2,
            "kind": "tenant_isolation_get",
            "rule_key": "TI-SYN-001",
            "owner_actor": "TENANT_B",
            "challenger_actor": "TENANT_A",
            "owner_path": "/api/invoices/inv_b_001",
            "challenger_path": "/api/invoices/inv_a_001",
            "owner_control": {
                "status": 200,
                "pointer": "/id",
                "value": "inv_b_001"
            },
            "challenger_control": {
                "status": 200,
                "pointer": "/id",
                "value": "inv_a_001"
            },
            "denial": {
                "status": 403,
                "code_pointer": "/code",
                "code_value": "TENANT_ACCESS_DENIED"
            },
            "protected_markers": ["synthetic-b-canary-001"],
            "context_contract": "fixture_identity_v1"
        }))
        .map_err(|e| format!("rule serialize failed: {e}"))?;

        let rule = TenantIsolationRule::from_json_bytes(&rule_raw)
            .map_err(|e| format!("synthetic rule validation failed: {e}"))?;
        let (_canon_str, rule_sha256) =
            canonical_rule_and_hash(&rule).map_err(|e| format!("rule canonicalize failed: {e}"))?;
        let rule_canon_val: Value = serde_json::from_slice(&rule_raw)
            .map_err(|e| format!("rule json parse failed: {e}"))?;
        let rule_canon_bytes = canonicalize_serializable(&rule_canon_val)
            .map_err(|e| format!("rule canonical bytes failed: {e}"))?
            .into_bytes();
        let plan = ExecutionPlan::from_rule(&rule)
            .and_then(|p| p.with_rule_sha256(rule_sha256.clone()))
            .map_err(|e| format!("plan compile failed: {e}"))?;
        let plan_canon =
            canonicalize_serializable(&plan).map_err(|e| format!("plan canonical failed: {e}"))?;
        let plan_hash = sha256_hex(plan_canon.as_bytes());

        let pre_ok = ContextSnapshot {
            expected_contract: plan.context_contract,
            verified_trusted_source: true,
            owner: ActorIdentityObservation {
                alias: plan.owner_actor.clone(),
                subject: "syn-sub-b".to_owned(),
                tenant_id: "tenant_b".to_owned(),
                active: true,
                expired: false,
                fixture_revision: "syn-rev-1".to_owned(),
                deployment_revision: "syn-dep-1".to_owned(),
            },
            challenger: ActorIdentityObservation {
                alias: plan.challenger_actor.clone(),
                subject: "syn-sub-a".to_owned(),
                tenant_id: "tenant_a".to_owned(),
                active: true,
                expired: false,
                fixture_revision: "syn-rev-1".to_owned(),
                deployment_revision: "syn-dep-1".to_owned(),
            },
        };
        let post_ok = pre_ok.clone();

        let owner_path = plan.probes[0].path.clone();
        let chall_path = plan.probes[1].path.clone();
        let make_pos = |ordinal: u8, kind: ProbeKind| {
            let is_owner = matches!(
                kind,
                ProbeKind::PositiveOwnerControl | ProbeKind::PostOwnerControl
            );
            ProbeObservation {
                ordinal,
                kind,
                actor: if is_owner {
                    plan.owner_actor.clone()
                } else {
                    plan.challenger_actor.clone()
                },
                path: if is_owner {
                    owner_path.clone()
                } else {
                    chall_path.clone()
                },
                attempt_id: None,
                status: Some(200),
                control_ok: Some(true),
                denial_match: None,
                protected_marker_seen: None,
                inspection_complete: true,
                unsupported_media_type: false,
                truncated_or_malformed: false,
                latency_ms: 12,
                transport_error: None,
            }
        };
        let make_neg =
            |status: Option<u16>,
             denial_match: Option<bool>,
             marker_seen: Option<bool>,
             complete: bool,
             err: Option<TransportFailureKind>| ProbeObservation {
                ordinal: 3,
                kind: ProbeKind::NegativeCrossTenant,
                actor: plan.challenger_actor.clone(),
                path: owner_path.clone(),
                attempt_id: None,
                status,
                control_ok: None,
                denial_match,
                protected_marker_seen: marker_seen,
                inspection_complete: complete,
                unsupported_media_type: false,
                truncated_or_malformed: false,
                latency_ms: 15,
                transport_error: err,
            };

        let p1_ok = make_pos(1, ProbeKind::PositiveOwnerControl);
        let p2_ok = make_pos(2, ProbeKind::PositiveChallengerControl);
        let p3_pass = make_neg(Some(403), Some(true), Some(false), true, None);
        let p3_fail = make_neg(Some(200), Some(false), Some(true), true, None);
        let p3_inc = make_neg(Some(302), Some(false), Some(false), true, None);
        let p3_err = make_neg(None, None, None, false, Some(TransportFailureKind::Timeout));
        let p4_ok = make_pos(4, ProbeKind::PostOwnerControl);
        let p5_ok = make_pos(5, ProbeKind::PostChallengerControl);

        let ctx_ok = ContextObservation {
            pre: Some(pre_ok),
            post: Some(post_ok),
            pre_error: None,
            post_error: None,
        };

        let pass_obs = RunObservations {
            attempt_id: None,
            context: ctx_ok.clone(),
            probes: vec![
                p1_ok.clone(),
                p2_ok.clone(),
                p3_pass,
                p4_ok.clone(),
                p5_ok.clone(),
            ],
            execution_error: None,
        };
        let fail_obs = RunObservations {
            probes: vec![
                p1_ok.clone(),
                p2_ok.clone(),
                p3_fail,
                p4_ok.clone(),
                p5_ok.clone(),
            ],
            ..pass_obs.clone()
        };
        let inc_obs = RunObservations {
            probes: vec![
                p1_ok.clone(),
                p2_ok.clone(),
                p3_inc,
                p4_ok.clone(),
                p5_ok.clone(),
            ],
            ..pass_obs.clone()
        };
        let err_full_obs = RunObservations {
            probes: vec![p1_ok.clone(), p2_ok.clone(), p3_err.clone(), p4_ok, p5_ok],
            ..pass_obs.clone()
        };
        let err_partial_obs = RunObservations {
            probes: vec![p1_ok, p2_ok, p3_err],
            execution_error: Some(TransportFailureKind::Timeout),
            ..pass_obs.clone()
        };

        let pass_res = evaluate(&plan, &pass_obs);
        let fail_res = evaluate(&plan, &fail_obs);
        let inc_res = evaluate(&plan, &inc_obs);
        let err_res = evaluate(&plan, &err_full_obs);
        let err_part_res = evaluate(&plan, &err_partial_obs);

        if pass_res.outcome != VerificationOutcome::Pass
            || fail_res.outcome != VerificationOutcome::Fail
            || inc_res.outcome != VerificationOutcome::Inconclusive
            || err_res.outcome != VerificationOutcome::Error
            || err_part_res.outcome != VerificationOutcome::Error
        {
            return Err("internal synthetic archetype evaluation mismatch".to_owned());
        }

        let serialize_5 = |p: &[ProbeObservation]| -> Result<[String; 5], String> {
            Ok([
                serde_json::to_string(&p[0]).map_err(|e| e.to_string())?,
                serde_json::to_string(&p[1]).map_err(|e| e.to_string())?,
                serde_json::to_string(&p[2]).map_err(|e| e.to_string())?,
                serde_json::to_string(&p[3]).map_err(|e| e.to_string())?,
                serde_json::to_string(&p[4]).map_err(|e| e.to_string())?,
            ])
        };

        Ok(Self {
            rule_json_str: String::from_utf8(rule_canon_bytes.clone())
                .map_err(|e| e.to_string())?,
            rule_canon_bytes,
            rule_sha256,
            plan_hash,
            pass_obs_json: serialize_5(&pass_obs.probes)?,
            fail_obs_json: serialize_5(&fail_obs.probes)?,
            inconclusive_obs_json: serialize_5(&inc_obs.probes)?,
            error_full_obs_json: serialize_5(&err_full_obs.probes)?,
            error_partial_obs_json: [
                serde_json::to_string(&err_partial_obs.probes[0]).map_err(|e| e.to_string())?,
                serde_json::to_string(&err_partial_obs.probes[1]).map_err(|e| e.to_string())?,
                serde_json::to_string(&err_partial_obs.probes[2]).map_err(|e| e.to_string())?,
            ],
            pass_ev_template: json!({"synthetic": true, "dataset": "w05_ext", "outcome": "PASS"})
                .to_string(),
            fail_ev_template: json!({"synthetic": true, "dataset": "w05_ext", "outcome": "FAIL"})
                .to_string(),
            inc_ev_template:
                json!({"synthetic": true, "dataset": "w05_ext", "outcome": "INCONCLUSIVE"})
                    .to_string(),
            err_ev_template: json!({"synthetic": true, "dataset": "w05_ext", "outcome": "ERROR"})
                .to_string(),
            pass_reason: pass_res.reason.as_str().to_owned(),
            fail_reason: fail_res.reason.as_str().to_owned(),
            inc_reason: inc_res.reason.as_str().to_owned(),
            err_reason: err_res.reason.as_str().to_owned(),
        })
    }
}

/// Streams synthetic data into PostgreSQL using bounded-memory `COPY ... FROM STDIN (FORMAT csv)`.
pub async fn generate_and_seed_synthetic_dataset(
    pool: &PgPool,
    db_cfg: &DbConfig,
    cfg: &GeneratorConfig,
    mut on_progress: impl FnMut(&str),
) -> Result<IngestionReport, String> {
    cfg.outcome_mix.validate()?;
    ensure_synthetic_env_safe(db_cfg, cfg.explicit_synthetic_env, cfg.allow_remote_dev)?;

    let counts = cfg.size.counts();
    let batch_size = cfg.batch_size.clamp(100, 25_000);
    let archetypes = OutcomeArchetypes::build()?;

    if cfg.dry_run {
        return Ok(IngestionReport {
            size: cfg.size.as_str().to_owned(),
            seed: cfg.seed,
            dry_run: true,
            counts,
            auxiliary_target_approvals: counts.target_versions,
            auxiliary_rule_approvals: counts.rule_versions,
            duration_ms: 0.0,
            records_per_sec: 0.0,
            db_size_bytes: 0,
            table_size_bytes: 0,
            index_size_bytes: 0,
            failed_insertions: 0,
            validation: ValidationSummary {
                primary_total_observed: 0,
                orphan_fk_violations: 0,
                pass_with_violation_rows: 0,
                synthetic_signed_rows: 0,
                outcome_pass_count: 0,
                outcome_fail_count: 0,
                outcome_inconclusive_count: 0,
                outcome_error_count: 0,
                queued_count: 0,
                running_count: 0,
            },
        });
    }

    let started = Instant::now();
    let base_ts = OffsetDateTime::from_unix_timestamp(1_760_000_000)
        .map_err(|e| format!("time init failed: {e}"))?;
    let mut prng = SplitMix64::new(cfg.seed);

    let seed = cfg.seed;
    let total_orgs = counts.orgs;
    let total_users = counts.users;
    let total_projects = counts.projects;
    let proj_per_org = (total_projects / total_orgs).max(1);

    // Precompute deterministic entity assignments cleanly with compact Vec<Uuid> metadata.
    on_progress(&format!(
        "Seeding {} ({} primary records, seed={:#x})...",
        cfg.size.as_str(),
        counts.total_primary(),
        cfg.seed
    ));

    // 1. Organizations (100)
    stream_csv_batches(
        pool,
        "COPY verifystack.organizations (id, slug, name, status, created_at, is_synthetic) FROM STDIN (FORMAT csv)",
        counts.orgs,
        batch_size,
        |i, buf| {
            let id = det_uuid(seed, 1, i as u64);
            let status = if i % 50 == 49 { "revoked" } else { "active" };
            let ts = fmt_ts(base_ts - Duration::days(180) + Duration::minutes(i as i64));
            write_csv_row(
                buf,
                &[
                    &id.to_string(),
                    &format!("syn-org-{i:04}"),
                    &format!("Synthetic Org {i:04}"),
                    status,
                    &ts,
                    "true",
                ],
            );
        },
    )
    .await?;

    // 2. Users (2,000)
    stream_csv_batches(
        pool,
        "COPY verifystack.users (id, issuer, subject, status, created_at, is_synthetic) FROM STDIN (FORMAT csv)",
        counts.users,
        batch_size,
        |i, buf| {
            let id = det_uuid(seed, 2, i as u64);
            let status = if i % 40 == 39 { "revoked" } else { "active" };
            let ts = fmt_ts(base_ts - Duration::days(170) + Duration::minutes(i as i64));
            write_csv_row(
                buf,
                &[
                    &id.to_string(),
                    "https://cognito-idp.us-east-1.amazonaws.com/us-east-1_SynStub",
                    &format!("syn-user-{i:06}"),
                    status,
                    &ts,
                    "true",
                ],
            );
        },
    )
    .await?;

    // 3. Organization memberships (2,500) — deterministic unique `(org_idx, user_idx)` pairs.
    let users_per_org = (total_users / total_orgs).max(1);
    let mut mem_pairs: Vec<(usize, usize, &'static str, bool)> =
        Vec::with_capacity(counts.org_memberships);
    for i in 0..counts.org_memberships {
        let (org_idx, user_idx) = if i < total_users {
            (i / users_per_org % total_orgs, i)
        } else {
            let extra = i - total_users;
            let o = (extra * 7 + 1) % total_orgs;
            let u = (extra * 13 + 3) % total_users;
            // Ensure uniqueness against primary org `(u / users_per_org % total_orgs, u)`.
            let primary_o = (u / users_per_org) % total_orgs;
            let safe_o = if o == primary_o {
                (o + 1) % total_orgs
            } else {
                o
            };
            (safe_o, u)
        };
        let role = match i % 10 {
            0..=1 => "admin",
            2..=6 => "developer",
            _ => "viewer",
        };
        let revoked = i % 50 == 48;
        mem_pairs.push((org_idx, user_idx, role, revoked));
    }
    // Deduplicate `(org_idx, user_idx)` deterministically if `extra` collided with itself.
    let mut seen_mem = BTreeMap::new();
    for entry in mem_pairs {
        let mut o = entry.0;
        let mut u = entry.1;
        while seen_mem.contains_key(&(o, u)) {
            u = (u + 1) % total_users;
            if u == 0 {
                o = (o + 1) % total_orgs;
            }
        }
        seen_mem.insert((o, u), (entry.2, entry.3));
    }
    type MemEntry = ((usize, usize), (&'static str, bool));
    let mem_vec: Vec<MemEntry> = seen_mem.into_iter().collect();

    stream_csv_batches(
        pool,
        "COPY verifystack.memberships (org_id, user_id, role, revoked_at, created_at) FROM STDIN (FORMAT csv)",
        mem_vec.len(),
        batch_size,
        |i, buf| {
            let ((o, u), (role, revoked)) = mem_vec[i];
            let oid = det_uuid(seed, 1, o as u64).to_string();
            let uid = det_uuid(seed, 2, u as u64).to_string();
            let rev = if revoked {
                Some(fmt_ts(base_ts - Duration::days(20)))
            } else {
                None
            };
            let ts = fmt_ts(base_ts - Duration::days(165));
            write_csv_row_opts(
                buf,
                &[
                    Some(oid.as_str()),
                    Some(uid.as_str()),
                    Some(role),
                    rev.as_deref(),
                    Some(ts.as_str()),
                ],
            );
        },
    )
    .await?;

    // 4. Projects (1,000)
    stream_csv_batches(
        pool,
        "COPY verifystack.projects (id, org_id, slug, name, status, created_at, is_synthetic) FROM STDIN (FORMAT csv)",
        counts.projects,
        batch_size,
        |i, buf| {
            let pid = det_uuid(seed, 3, i as u64).to_string();
            let org_idx = i / proj_per_org % total_orgs;
            let oid = det_uuid(seed, 1, org_idx as u64).to_string();
            let status = if i % 100 == 99 { "revoked" } else { "active" };
            let ts = fmt_ts(base_ts - Duration::days(160) + Duration::minutes(i as i64));
            write_csv_row(
                buf,
                &[
                    &pid,
                    &oid,
                    &format!("syn-proj-{i:04}"),
                    &format!("Synthetic Project {i:04}"),
                    status,
                    &ts,
                    "true",
                ],
            );
        },
    )
    .await?;

    // 5. Project memberships (5,000) — every row derives `(org_idx, user_idx)` from `mem_vec`!
    let mut org_mem_by_org: Vec<Vec<(usize, &'static str)>> = vec![Vec::new(); total_orgs];
    for ((o, u), (role, _)) in &mem_vec {
        org_mem_by_org[*o].push((*u, *role));
    }
    let mut pm_seen = BTreeMap::new();
    let mut pm_rows: Vec<(usize, usize, usize, &'static str, bool)> =
        Vec::with_capacity(counts.project_memberships);
    for i in 0..counts.project_memberships {
        let mut p_idx = i % total_projects;
        let mut org_idx = p_idx / proj_per_org % total_orgs;
        let list = &org_mem_by_org[org_idx];
        let mut pick = (i / total_projects) % list.len().max(1);
        let mut u_idx = list[pick].0;
        let role = list[pick].1;
        while pm_seen.contains_key(&(p_idx, u_idx)) {
            pick += 1;
            if pick >= org_mem_by_org[org_idx].len() {
                p_idx = (p_idx + 1) % total_projects;
                org_idx = p_idx / proj_per_org % total_orgs;
                pick = 0;
            }
            u_idx = org_mem_by_org[org_idx][pick].0;
        }
        pm_seen.insert((p_idx, u_idx), ());
        pm_rows.push((p_idx, org_idx, u_idx, role, i % 60 == 59));
    }
    stream_csv_batches(
        pool,
        "COPY verifystack.project_members (project_id, org_id, user_id, role, revoked_at, created_at) FROM STDIN (FORMAT csv)",
        pm_rows.len(),
        batch_size,
        |i, buf| {
            let (p_idx, o_idx, u_idx, role, rev_flag) = pm_rows[i];
            let pid = det_uuid(seed, 3, p_idx as u64).to_string();
            let oid = det_uuid(seed, 1, o_idx as u64).to_string();
            let uid = det_uuid(seed, 2, u_idx as u64).to_string();
            let rev = if rev_flag {
                Some(fmt_ts(base_ts - Duration::days(15)))
            } else {
                None
            };
            let ts = fmt_ts(base_ts - Duration::days(155));
            write_csv_row_opts(
                buf,
                &[
                    Some(pid.as_str()),
                    Some(oid.as_str()),
                    Some(uid.as_str()),
                    Some(role),
                    rev.as_deref(),
                    Some(ts.as_str()),
                ],
            );
        },
    )
    .await?;

    // 6. Target versions (2,000) & auxiliary target approvals (2,000)
    let tgt_policy = r#"{"allowed_paths":["/api/invoices/inv_a_001","/api/invoices/inv_b_001","/api/context/identity"]}"#;
    let tgt_hash = sha256_hex(tgt_policy.as_bytes());
    stream_csv_batches(
        pool,
        "COPY verifystack.target_versions (id, project_id, target_key, concurrency_target_key, version, profile, origin, policy_json, hash, created_at) FROM STDIN (FORMAT csv)",
        counts.target_versions,
        batch_size,
        |i, buf| {
            let tid = det_uuid(seed, 4, i as u64).to_string();
            let p_idx = i % total_projects;
            let pid = det_uuid(seed, 3, p_idx as u64).to_string();
            let ver = (i / total_projects) + 1;
            let origin = format!("https://syn-target-{p_idx:04}.example.invalid");
            let ckey = format!("syn:target:{p_idx:04}");
            let ts = fmt_ts(base_ts - Duration::days(150));
            write_csv_row(
                buf,
                &[
                    &tid,
                    &pid,
                    "syn-target-main",
                    &ckey,
                    &ver.to_string(),
                    "aws_demo",
                    &origin,
                    tgt_policy,
                    &tgt_hash,
                    &ts,
                ],
            );
        },
    )
    .await?;

    stream_csv_batches(
        pool,
        "COPY verifystack.target_approvals (id, project_id, target_version_id, approver_user_id, authorization_ref, approved_at, expires_at, revoked_at) FROM STDIN (FORMAT csv)",
        counts.target_versions,
        batch_size,
        |i, buf| {
            let aid = det_uuid(seed, 40, i as u64).to_string();
            let p_idx = i % total_projects;
            let pid = det_uuid(seed, 3, p_idx as u64).to_string();
            let tid = det_uuid(seed, 4, i as u64).to_string();
            let uid = det_uuid(seed, 2, 0).to_string();
            let app_at = fmt_ts(base_ts - Duration::days(150));
            // Keep synthetic approvals safely expired so real runners never execute them.
            let exp_at = fmt_ts(base_ts - Duration::days(5));
            let rev_at = if i % 10 == 9 {
                Some(fmt_ts(base_ts - Duration::days(10)))
            } else {
                None
            };
            write_csv_row_opts(
                buf,
                &[
                    Some(aid.as_str()),
                    Some(pid.as_str()),
                    Some(tid.as_str()),
                    Some(uid.as_str()),
                    Some("syn-approval-expired"),
                    Some(app_at.as_str()),
                    Some(exp_at.as_str()),
                    rev_at.as_deref(),
                ],
            );
        },
    )
    .await?;

    // 7. Actor versions (4,000) — non-functional local-dummy references (`A` and `B` per project).
    stream_csv_batches(
        pool,
        "COPY verifystack.actor_versions (id, project_id, alias, version, provider, secret_ref, expected_subject, expected_tenant, status, created_at) FROM STDIN (FORMAT csv)",
        counts.actor_versions,
        batch_size,
        |i, buf| {
            let aid = det_uuid(seed, 5, i as u64).to_string();
            let p_idx = i % total_projects;
            let pid = det_uuid(seed, 3, p_idx as u64).to_string();
            let slot = i / total_projects;
            let (alias, ver, tenant, sub) = if slot.is_multiple_of(2) {
                (
                    "TENANT_B",
                    (slot / 2) + 1,
                    format!("tenant_b_{p_idx:04}"),
                    format!("syn-owner-{p_idx:04}"),
                )
            } else {
                (
                    "TENANT_A",
                    (slot / 2) + 1,
                    format!("tenant_a_{p_idx:04}"),
                    format!("syn-challenger-{p_idx:04}"),
                )
            };
            let sref = format!("local-dummy://syn-p{p_idx:04}-{alias}-v{ver}");
            let status = if i % 40 == 39 { "revoked" } else { "active" };
            let ts = fmt_ts(base_ts - Duration::days(145));
            write_csv_row(
                buf,
                &[
                    &aid,
                    &pid,
                    alias,
                    &ver.to_string(),
                    "local_synthetic",
                    &sref,
                    &sub,
                    &tenant,
                    status,
                    &ts,
                ],
            );
        },
    )
    .await?;

    // 8. Verification rules (5,000) & rule versions (10,000) & rule approvals (10,000)
    stream_csv_batches(
        pool,
        "COPY verifystack.rules (id, project_id, rule_key, title, created_at) FROM STDIN (FORMAT csv)",
        counts.rules,
        batch_size,
        |i, buf| {
            let rid = det_uuid(seed, 6, i as u64).to_string();
            let p_idx = i % total_projects;
            let pid = det_uuid(seed, 3, p_idx as u64).to_string();
            let rslot = i / total_projects;
            let ts = fmt_ts(base_ts - Duration::days(140));
            write_csv_row(
                buf,
                &[
                    &rid,
                    &pid,
                    &format!("TI-SYN-{rslot:03}"),
                    &format!("Synthetic Tenant Isolation Rule {rslot:03}"),
                    &ts,
                ],
            );
        },
    )
    .await?;

    let canon_hex = format!("\\x{}", hex::encode(&archetypes.rule_canon_bytes));
    stream_csv_batches(
        pool,
        "COPY verifystack.rule_versions (id, project_id, rule_id, version, canonical_rule, rule_json, sha256, created_by, created_at) FROM STDIN (FORMAT csv)",
        counts.rule_versions,
        batch_size,
        |i, buf| {
            let rvid = det_uuid(seed, 7, i as u64).to_string();
            let rule_idx = i % counts.rules;
            let p_idx = rule_idx % total_projects;
            let pid = det_uuid(seed, 3, p_idx as u64).to_string();
            let rid = det_uuid(seed, 6, rule_idx as u64).to_string();
            let ver = (i / counts.rules) + 1;
            let uid = det_uuid(seed, 2, 0).to_string();
            let ts = fmt_ts(base_ts - Duration::days(135));
            write_csv_row(
                buf,
                &[
                    &rvid,
                    &pid,
                    &rid,
                    &ver.to_string(),
                    &canon_hex,
                    &archetypes.rule_json_str,
                    &archetypes.rule_sha256,
                    &uid,
                    &ts,
                ],
            );
        },
    )
    .await?;

    stream_csv_batches(
        pool,
        "COPY verifystack.rule_version_approvals (id, project_id, rule_version_id, approved_by, approval_ref, approved_at, revoked_at) FROM STDIN (FORMAT csv)",
        counts.rule_versions,
        batch_size,
        |i, buf| {
            let aid = det_uuid(seed, 70, i as u64).to_string();
            let rule_idx = i % counts.rules;
            let p_idx = rule_idx % total_projects;
            let pid = det_uuid(seed, 3, p_idx as u64).to_string();
            let rvid = det_uuid(seed, 7, i as u64).to_string();
            let uid = det_uuid(seed, 2, 0).to_string();
            let app = fmt_ts(base_ts - Duration::days(135));
            let rev = Some(fmt_ts(base_ts - Duration::days(5)));
            write_csv_row_opts(
                buf,
                &[
                    Some(aid.as_str()),
                    Some(pid.as_str()),
                    Some(rvid.as_str()),
                    Some(uid.as_str()),
                    Some("syn-rule-revoked"),
                    Some(app.as_str()),
                    rev.as_deref(),
                ],
            );
        },
    )
    .await?;

    // 9. Deployments (8,000)
    stream_csv_batches(
        pool,
        "COPY verifystack.deployments (id, project_id, target_version_id, artifact_digest, revision, source, provenance_status, created_at, is_synthetic) FROM STDIN (FORMAT csv)",
        counts.deployments,
        batch_size,
        |i, buf| {
            let did = det_uuid(seed, 8, i as u64).to_string();
            let p_idx = i % total_projects;
            let pid = det_uuid(seed, 3, p_idx as u64).to_string();
            let t_idx = p_idx % counts.target_versions;
            let tid = det_uuid(seed, 4, t_idx as u64).to_string();
            let dhash = sha256_hex(format!("syn-dep-{i}").as_bytes());
            let prov = match i % 5 {
                0 => "caller_declared",
                1..=3 => "local_untrusted",
                _ => "trusted_controller",
            };
            let ts = fmt_ts(base_ts - Duration::days(130) + Duration::minutes(i as i64));
            write_csv_row(
                buf,
                &[
                    &did,
                    &pid,
                    &tid,
                    &dhash,
                    &format!("syn-rev-{i:06}"),
                    "synthetic-ci",
                    prov,
                    &ts,
                    "true",
                ],
            );
        },
    )
    .await?;

    // 10. CI Tokens (400) — digest-only non-functional hashes (`0x00`..SHA256)
    stream_csv_batches(
        pool,
        "COPY verifystack.ci_tokens (id, org_id, project_id, token_digest, allowed_ops, expires_at, revoked_at, created_at) FROM STDIN (FORMAT csv)",
        counts.ci_tokens,
        batch_size,
        |i, buf| {
            let p_idx = i % total_projects;
            let o_idx = p_idx / proj_per_org % total_orgs;
            let oid = det_uuid(seed, 1, o_idx as u64).to_string();
            let pid = det_uuid(seed, 3, p_idx as u64).to_string();
            let digest = sha256_hex(format!("syn-nonfunc-ci-{i}").as_bytes());
            let digest_hex = format!("\\x{digest}");
            let expired_or_revoked = i % 4 == 3;
            let exp = if expired_or_revoked {
                fmt_ts(base_ts - Duration::days(10))
            } else {
                fmt_ts(base_ts + Duration::days(30))
            };
            let rev = if i % 8 == 7 {
                Some(fmt_ts(base_ts - Duration::days(5)))
            } else {
                None
            };
            let ts = fmt_ts(base_ts - Duration::days(90));
            let tok_id = format!("syn-ci-{i:04}");
            write_csv_row_opts(
                buf,
                &[
                    Some(tok_id.as_str()),
                    Some(oid.as_str()),
                    Some(pid.as_str()),
                    Some(digest_hex.as_str()),
                    Some("{read_authorized_results}"),
                    Some(exp.as_str()),
                    rev.as_deref(),
                    Some(ts.as_str()),
                ],
            );
        },
    )
    .await?;

    on_progress("Seeding 120k runs + 600k probe observations + run results + audit events...");

    // 11. Runs (120,000 at Scale)
    // Skew org activity: 60% of runs go to top 20% orgs; remainder distributed across all orgs.
    // Exact terminal count == `counts.run_results`; remaining `queued_and_running` (`<= 30`) hold QUEUED/RUNNING edge states.
    let terminal_runs = counts.run_results;
    let non_terminal_runs = counts.runs.saturating_sub(terminal_runs);
    let queued_target = (non_terminal_runs / 2).min(20);
    let running_target = non_terminal_runs.saturating_sub(queued_target);
    let req_hash = sha256_hex(b"syn-request-canonical");

    // Precompute deterministic run metadata cleanly while streaming `runs`:
    // Store minimal outcome class + project index only (120k * 4 bytes = 480 KiB!).
    let mut run_meta: Vec<(u32, u8)> = Vec::with_capacity(counts.runs);
    // Outcome code: 0 = PASS, 1 = FAIL, 2 = INCONCLUSIVE, 3 = ERROR (full 5), 4 = ERROR (partial 3 + 2 retry), 5 = QUEUED, 6 = RUNNING
    let pass_cut = (terminal_runs * cfg.outcome_mix.pass_pct as usize) / 100;
    let fail_cut = pass_cut + (terminal_runs * cfg.outcome_mix.fail_pct as usize) / 100;
    let inc_cut = fail_cut + (terminal_runs * cfg.outcome_mix.inconclusive_pct as usize) / 100;

    // Exact partial-probe budget so total observations == `counts.probe_observations`:
    // Base completed runs * 5 + retry/extra probes to hit exact target.
    let base_full_obs = terminal_runs * 5;
    let delta = counts.probe_observations as isize - base_full_obs as isize;
    let mut retry_pairs_needed: usize = if delta > 0 { (delta as usize) / 2 } else { 0 };
    let single_extra_needed: usize = if delta > 0 { (delta as usize) % 2 } else { 0 };
    let mut partial_only_needed: usize = if delta < 0 {
        ((-delta) as usize) / 2
    } else {
        0
    };

    for i in 0..counts.runs {
        let p_idx = if i == 0 {
            0
        } else {
            let org_idx = if prng.next_usize(10) < 6 {
                prng.next_usize((total_orgs / 5).max(1))
            } else {
                prng.next_usize(total_orgs)
            };
            let p_in_org = prng.next_usize(proj_per_org);
            (org_idx * proj_per_org + p_in_org) % total_projects
        };

        let kind = if i < terminal_runs {
            if i < pass_cut {
                0
            } else if i < fail_cut {
                1
            } else if i < inc_cut {
                2
            } else if partial_only_needed > 0 {
                partial_only_needed -= 1;
                4
            } else if retry_pairs_needed > 0 {
                retry_pairs_needed -= 1;
                4 // 3 failed + 5 or 4? Wait: let's encode cleanly below!
            } else {
                3
            }
        } else if i < terminal_runs + queued_target {
            5
        } else {
            6
        };
        run_meta.push((p_idx as u32, kind));
    }

    // Check synthetic runner principal for historical FK reference on terminal/RUNNING `worker_id`
    // (worker_id nullable on terminal runs or references a single non-functional synthetic runner).
    sqlx::query(
        "INSERT INTO verifystack.runner_principals (runner_id, org_id, secret_digest, status)
         VALUES ($1, $2, $3, 'revoked')
         ON CONFLICT (runner_id) DO NOTHING",
    )
    .bind("syn-runner-disabled-01")
    .bind(det_uuid(seed, 1, 0))
    .bind(sha256_hex(b"syn-disabled-runner-digest").as_bytes()[..32].to_vec())
    .execute(pool)
    .await
    .map_err(|e| format!("insert synthetic runner placeholder failed: {e}"))?;

    stream_csv_batches(
        pool,
        "COPY verifystack.runs (id, project_id, org_id, rule_version_id, target_version_id, owner_actor_version_id, challenger_actor_version_id, deployment_id, concurrency_target_key, plan_hash, request_hash, idempotency_key, state, worker_id, attempt_id, claimed_at, lease_expires_at, deadline_at, queue_expires_at, terminal_reason, terminal_at, created_at, is_synthetic) FROM STDIN (FORMAT csv)",
        counts.runs,
        batch_size,
        |i, buf| {
            let (p_u32, kind) = run_meta[i];
            let p_idx = p_u32 as usize;
            let o_idx = p_idx / proj_per_org % total_orgs;
            let rid_val = det_uuid(seed, 9, i as u64).to_string();
            let pid = det_uuid(seed, 3, p_idx as u64).to_string();
            let oid = det_uuid(seed, 1, o_idx as u64).to_string();

            let r_idx = p_idx % counts.rules;
            let rv_idx = if r_idx + counts.rules < counts.rule_versions && (i % 2 == 1) {
                r_idx + counts.rules
            } else {
                r_idx
            };
            let rvid = det_uuid(seed, 7, rv_idx as u64).to_string();
            let t_idx = p_idx % counts.target_versions;
            let tid = det_uuid(seed, 4, t_idx as u64).to_string();
            let owner_idx = p_idx % counts.actor_versions;
            let chall_idx = (p_idx + total_projects) % counts.actor_versions;
            let oa_id = det_uuid(seed, 5, owner_idx as u64).to_string();
            let ca_id = det_uuid(seed, 5, chall_idx as u64).to_string();
            let dep_idx = p_idx % counts.deployments;
            let did = det_uuid(seed, 8, dep_idx as u64).to_string();

            let ckey = format!("syn:target:{p_idx:04}");
            let idem = format!("syn-run-{i:07}");
            let created = base_ts - Duration::days(90) + Duration::seconds((i as i64) * 60);
            let q_exp = fmt_ts(created + Duration::seconds(120));
            let created_s = fmt_ts(created);

            let (state, wid, att, claimed, lease_exp, dead, term_r, term_at) = match kind {
                0 => (
                    "PASS",
                    None,
                    Some(det_uuid(seed, 10, i as u64).to_string()),
                    None,
                    None,
                    None,
                    Some(archetypes.pass_reason.as_str()),
                    Some(fmt_ts(created + Duration::seconds(4))),
                ),
                1 => (
                    "FAIL",
                    None,
                    Some(det_uuid(seed, 10, i as u64).to_string()),
                    None,
                    None,
                    None,
                    Some(archetypes.fail_reason.as_str()),
                    Some(fmt_ts(created + Duration::seconds(4))),
                ),
                2 => (
                    "INCONCLUSIVE",
                    None,
                    Some(det_uuid(seed, 10, i as u64).to_string()),
                    None,
                    None,
                    None,
                    Some(archetypes.inc_reason.as_str()),
                    Some(fmt_ts(created + Duration::seconds(4))),
                ),
                3 | 4 => (
                    "ERROR",
                    None,
                    Some(det_uuid(seed, 10, i as u64).to_string()),
                    None,
                    None,
                    None,
                    Some(archetypes.err_reason.as_str()),
                    Some(fmt_ts(created + Duration::seconds(5))),
                ),
                5 => ("QUEUED", None, None, None, None, None, None, None),
                _ => (
                    "RUNNING",
                    Some("syn-runner-disabled-01"),
                    Some(det_uuid(seed, 10, i as u64).to_string()),
                    Some(fmt_ts(created + Duration::seconds(1))),
                    Some(fmt_ts(base_ts - Duration::minutes(10))), // expired lease edge case
                    Some(fmt_ts(base_ts - Duration::minutes(9))),
                    None,
                    None,
                ),
            };

            write_csv_row_opts(
                buf,
                &[
                    Some(rid_val.as_str()),
                    Some(pid.as_str()),
                    Some(oid.as_str()),
                    Some(rvid.as_str()),
                    Some(tid.as_str()),
                    Some(oa_id.as_str()),
                    Some(ca_id.as_str()),
                    Some(did.as_str()),
                    Some(ckey.as_str()),
                    Some(archetypes.plan_hash.as_str()),
                    Some(req_hash.as_str()),
                    Some(idem.as_str()),
                    Some(state),
                    wid,
                    att.as_deref(),
                    claimed.as_deref(),
                    lease_exp.as_deref(),
                    dead.as_deref(),
                    Some(q_exp.as_str()),
                    term_r,
                    term_at.as_deref(),
                    Some(created_s.as_str()),
                    Some("true"),
                ],
            );
        },
    )
    .await?;
    let _ = running_target;

    // 12. Probe Observations (exact `counts.probe_observations` = 600,000 at Scale)
    // Generate cleanly using a deterministic sequence matching run outcomes and interrupted edge cases.
    let obs_target = counts.probe_observations;
    let mut obs_plan: Vec<(usize, u8, u8, u8)> = Vec::with_capacity(obs_target);
    // Tuple: (run_idx, attempt_variant (0 = main, 1 = extra attempt), ordinal 1..5, obs_kind)
    for (i, &(_p, kind)) in run_meta.iter().enumerate() {
        if obs_plan.len() >= obs_target {
            break;
        }
        match kind {
            0..=3 => {
                for ord in 1..=5u8 {
                    if obs_plan.len() < obs_target {
                        obs_plan.push((i, 0, ord, kind));
                    }
                }
            }
            4 => {
                for ord in 1..=3u8 {
                    if obs_plan.len() < obs_target {
                        obs_plan.push((i, 0, ord, 3));
                    }
                }
            }
            6 => {
                // Interrupted RUNNING run with partial observations (`P1`, `P2`)
                for ord in 1..=2u8 {
                    if obs_plan.len() < obs_target {
                        obs_plan.push((i, 0, ord, 0));
                    }
                }
            }
            _ => {}
        }
    }
    // Top up remaining exact probe count via multi-attempt retry histories on ERROR/FAIL runs
    let mut extra_run = 0usize;
    while obs_plan.len() < obs_target && !run_meta.is_empty() {
        let idx = (extra_run * 7) % terminal_runs.max(1);
        for ord in 1..=5u8 {
            if obs_plan.len() < obs_target {
                obs_plan.push((idx, (extra_run / terminal_runs.max(1) + 1) as u8, ord, 3));
            }
        }
        extra_run += 1;
    }
    let _ = single_extra_needed;

    stream_csv_batches(
        pool,
        "COPY verifystack.probe_observations (id, project_id, run_id, attempt_id, ordinal, sanitized_json, created_at) FROM STDIN (FORMAT csv)",
        obs_plan.len(),
        batch_size,
        |i, buf| {
            let (run_idx, att_var, ord, okind) = obs_plan[i];
            let p_idx = run_meta[run_idx].0 as usize;
            let oid_val = det_uuid(seed, 11, i as u64).to_string();
            let pid = det_uuid(seed, 3, p_idx as u64).to_string();
            let rid = det_uuid(seed, 9, run_idx as u64).to_string();
            let att_id = if att_var == 0 {
                det_uuid(seed, 10, run_idx as u64)
            } else {
                det_uuid(seed, 12, (run_idx as u64) * 10 + (att_var as u64))
            }
            .to_string();
            let json_payload = match okind {
                0 => &archetypes.pass_obs_json[(ord - 1) as usize],
                1 => &archetypes.fail_obs_json[(ord - 1) as usize],
                2 => &archetypes.inconclusive_obs_json[(ord - 1) as usize],
                _ => {
                    if ord <= 3 {
                        &archetypes.error_partial_obs_json[(ord - 1) as usize]
                    } else {
                        &archetypes.error_full_obs_json[(ord - 1) as usize]
                    }
                }
            };
            let ts = fmt_ts(
                base_ts - Duration::days(90) + Duration::seconds((run_idx as i64) * 60 + ord as i64),
            );
            write_csv_row(
                buf,
                &[
                    &oid_val,
                    &pid,
                    &rid,
                    &att_id,
                    &ord.to_string(),
                    json_payload,
                    &ts,
                ],
            );
        },
    )
    .await?;

    // 13. Run Results (`119,970` at Scale — strictly matching terminal runs!)
    let ev_hashes = [
        sha256_hex(archetypes.pass_ev_template.as_bytes()),
        sha256_hex(archetypes.fail_ev_template.as_bytes()),
        sha256_hex(archetypes.inc_ev_template.as_bytes()),
        sha256_hex(archetypes.err_ev_template.as_bytes()),
    ];
    stream_csv_batches(
        pool,
        "COPY verifystack.run_results (run_id, project_id, attempt_id, outcome, reason, observed_violation, evidence_json, evidence_hash, signing_status, created_at, is_synthetic) FROM STDIN (FORMAT csv)",
        terminal_runs,
        batch_size,
        |i, buf| {
            let (p_u32, kind) = run_meta[i];
            let p_idx = p_u32 as usize;
            let rid = det_uuid(seed, 9, i as u64).to_string();
            let pid = det_uuid(seed, 3, p_idx as u64).to_string();
            let att = det_uuid(seed, 10, i as u64).to_string();
            let (out_s, reason, viol, ev_json, ev_hash) = match kind {
                0 => (
                    "PASS",
                    archetypes.pass_reason.as_str(),
                    "false",
                    archetypes.pass_ev_template.as_str(),
                    ev_hashes[0].as_str(),
                ),
                1 => (
                    "FAIL",
                    archetypes.fail_reason.as_str(),
                    "true",
                    archetypes.fail_ev_template.as_str(),
                    ev_hashes[1].as_str(),
                ),
                2 => (
                    "INCONCLUSIVE",
                    archetypes.inc_reason.as_str(),
                    "false",
                    archetypes.inc_ev_template.as_str(),
                    ev_hashes[2].as_str(),
                ),
                _ => (
                    "ERROR",
                    archetypes.err_reason.as_str(),
                    "false",
                    archetypes.err_ev_template.as_str(),
                    ev_hashes[3].as_str(),
                ),
            };
            let ts = fmt_ts(base_ts - Duration::days(90) + Duration::seconds((i as i64) * 60 + 4));
            write_csv_row(
                buf,
                &[
                    &rid, &pid, &att, out_s, reason, viol, ev_json, ev_hash, "unsigned", &ts,
                    "true",
                ],
            );
        },
    )
    .await?;

    // 14. Audit Events (`120,030` at Scale)
    let audit_meta = r#"{"synthetic":true,"dataset":"w05_ext"}"#;
    stream_csv_batches(
        pool,
        "COPY verifystack.audit_events (id, org_id, project_id, actor_ref, action, object_ref, metadata_json, created_at, is_synthetic) FROM STDIN (FORMAT csv)",
        counts.audit_events,
        batch_size,
        |i, buf| {
            let aid = det_uuid(seed, 13, i as u64).to_string();
            let run_idx = i % counts.runs;
            let p_idx = run_meta[run_idx].0 as usize;
            let o_idx = p_idx / proj_per_org % total_orgs;
            let oid = det_uuid(seed, 1, o_idx as u64).to_string();
            let pid = det_uuid(seed, 3, p_idx as u64).to_string();
            let action = match i % 4 {
                0 => "run.created",
                1 => "run.claimed",
                2 => "run.completed",
                _ => "authz.allowed",
            };
            let ts = fmt_ts(base_ts - Duration::days(90) + Duration::seconds((i as i64) * 55));
            write_csv_row(
                buf,
                &[
                    &aid,
                    &oid,
                    &pid,
                    "syn:generator",
                    action,
                    &format!("run:{run_idx}"),
                    audit_meta,
                    &ts,
                    "true",
                ],
            );
        },
    )
    .await?;

    if cfg.run_analyze {
        on_progress("Running ANALYZE across verifystack schema...");
        let analyze_sql = "ANALYZE verifystack.organizations; ANALYZE verifystack.users; ANALYZE verifystack.memberships; ANALYZE verifystack.projects; ANALYZE verifystack.project_members; ANALYZE verifystack.target_versions; ANALYZE verifystack.target_approvals; ANALYZE verifystack.actor_versions; ANALYZE verifystack.rules; ANALYZE verifystack.rule_versions; ANALYZE verifystack.rule_version_approvals; ANALYZE verifystack.deployments; ANALYZE verifystack.ci_tokens; ANALYZE verifystack.runs; ANALYZE verifystack.probe_observations; ANALYZE verifystack.run_results; ANALYZE verifystack.audit_events;";
        sqlx::raw_sql(analyze_sql)
            .execute(pool)
            .await
            .map_err(|e| format!("ANALYZE failed: {}", sanitize_sqlx_error(&e)))?;
    }

    let elapsed = started.elapsed().as_secs_f64();
    let total_inserted = counts.total_primary();
    let throughput = if elapsed > 0.0 {
        (total_inserted as f64) / elapsed
    } else {
        0.0
    };

    on_progress("Validating integrity, constraints, and storage metrics...");
    let validation = validate_synthetic_integrity(pool).await?;
    let (db_size, table_size, index_size) = measure_storage_sizes(pool).await?;

    Ok(IngestionReport {
        size: cfg.size.as_str().to_owned(),
        seed: cfg.seed,
        dry_run: false,
        counts,
        auxiliary_target_approvals: counts.target_versions,
        auxiliary_rule_approvals: counts.rule_versions,
        duration_ms: elapsed * 1000.0,
        records_per_sec: throughput,
        db_size_bytes: db_size,
        table_size_bytes: table_size,
        index_size_bytes: index_size,
        failed_insertions: 0,
        validation,
    })
}

/// Validates schema counts, zero orphan FKs, PASS-without-violation invariant, and unsigned synthetic invariant.
pub async fn validate_synthetic_integrity(pool: &PgPool) -> Result<ValidationSummary, String> {
    let row = sqlx::query(
        "SELECT
            (SELECT COUNT(*)::int8 FROM verifystack.organizations WHERE is_synthetic = true)
          + (SELECT COUNT(*)::int8 FROM verifystack.users WHERE is_synthetic = true)
          + (SELECT COUNT(*)::int8 FROM verifystack.memberships m JOIN verifystack.organizations o ON o.id = m.org_id WHERE o.is_synthetic = true)
          + (SELECT COUNT(*)::int8 FROM verifystack.projects WHERE is_synthetic = true)
          + (SELECT COUNT(*)::int8 FROM verifystack.project_members pm JOIN verifystack.projects p ON p.id = pm.project_id WHERE p.is_synthetic = true)
          + (SELECT COUNT(*)::int8 FROM verifystack.target_versions tv JOIN verifystack.projects p ON p.id = tv.project_id WHERE p.is_synthetic = true)
          + (SELECT COUNT(*)::int8 FROM verifystack.actor_versions av JOIN verifystack.projects p ON p.id = av.project_id WHERE p.is_synthetic = true)
          + (SELECT COUNT(*)::int8 FROM verifystack.rules rl JOIN verifystack.projects p ON p.id = rl.project_id WHERE p.is_synthetic = true)
          + (SELECT COUNT(*)::int8 FROM verifystack.rule_versions rv JOIN verifystack.projects p ON p.id = rv.project_id WHERE p.is_synthetic = true)
          + (SELECT COUNT(*)::int8 FROM verifystack.deployments WHERE is_synthetic = true)
          + (SELECT COUNT(*)::int8 FROM verifystack.runs WHERE is_synthetic = true)
          + (SELECT COUNT(*)::int8 FROM verifystack.probe_observations po JOIN verifystack.runs r ON r.id = po.run_id WHERE r.is_synthetic = true)
          + (SELECT COUNT(*)::int8 FROM verifystack.run_results WHERE is_synthetic = true)
          + (SELECT COUNT(*)::int8 FROM verifystack.audit_events WHERE is_synthetic = true)
          + (SELECT COUNT(*)::int8 FROM verifystack.ci_tokens ct JOIN verifystack.projects p ON p.id = ct.project_id WHERE p.is_synthetic = true) AS primary_total,
          (SELECT COUNT(*)::int8 FROM verifystack.run_results WHERE is_synthetic = true AND outcome = 'PASS' AND observed_violation = true) AS pass_viol,
          (SELECT COUNT(*)::int8 FROM verifystack.run_results WHERE is_synthetic = true AND signing_status <> 'unsigned') AS syn_signed,
          (SELECT COUNT(*)::int8 FROM verifystack.run_results WHERE is_synthetic = true AND outcome = 'PASS') AS out_pass,
          (SELECT COUNT(*)::int8 FROM verifystack.run_results WHERE is_synthetic = true AND outcome = 'FAIL') AS out_fail,
          (SELECT COUNT(*)::int8 FROM verifystack.run_results WHERE is_synthetic = true AND outcome = 'INCONCLUSIVE') AS out_inc,
          (SELECT COUNT(*)::int8 FROM verifystack.run_results WHERE is_synthetic = true AND outcome = 'ERROR') AS out_err,
          (SELECT COUNT(*)::int8 FROM verifystack.runs WHERE is_synthetic = true AND state = 'QUEUED') AS q_cnt,
          (SELECT COUNT(*)::int8 FROM verifystack.runs WHERE is_synthetic = true AND state = 'RUNNING') AS r_cnt",
    )
    .fetch_one(pool)
    .await
    .map_err(|e| format!("validation query failed: {}", sanitize_sqlx_error(&e)))?;

    let orphan_fks: i64 = sqlx::query_scalar(
        "SELECT COUNT(*)::int8 FROM verifystack.runs r
         LEFT JOIN verifystack.projects p ON p.id = r.project_id AND p.org_id = r.org_id
         WHERE p.id IS NULL",
    )
    .fetch_one(pool)
    .await
    .map_err(|e| format!("orphan FK query failed: {}", sanitize_sqlx_error(&e)))?;

    Ok(ValidationSummary {
        primary_total_observed: row.try_get("primary_total").map_err(|e| e.to_string())?,
        orphan_fk_violations: orphan_fks,
        pass_with_violation_rows: row.try_get("pass_viol").map_err(|e| e.to_string())?,
        synthetic_signed_rows: row.try_get("syn_signed").map_err(|e| e.to_string())?,
        outcome_pass_count: row.try_get("out_pass").map_err(|e| e.to_string())?,
        outcome_fail_count: row.try_get("out_fail").map_err(|e| e.to_string())?,
        outcome_inconclusive_count: row.try_get("out_inc").map_err(|e| e.to_string())?,
        outcome_error_count: row.try_get("out_err").map_err(|e| e.to_string())?,
        queued_count: row.try_get("q_cnt").map_err(|e| e.to_string())?,
        running_count: row.try_get("r_cnt").map_err(|e| e.to_string())?,
    })
}

pub async fn measure_storage_sizes(pool: &PgPool) -> Result<(i64, i64, i64), String> {
    let row = sqlx::query(
        "SELECT
            pg_database_size(current_database())::int8 AS db_size,
            COALESCE(SUM(pg_table_size(c.oid)), 0)::int8 AS table_size,
            COALESCE(SUM(pg_indexes_size(c.oid)), 0)::int8 AS index_size
         FROM pg_class c
         JOIN pg_namespace n ON n.oid = c.relnamespace
         WHERE n.nspname = 'verifystack' AND c.relkind = 'r'",
    )
    .fetch_one(pool)
    .await
    .map_err(|e| format!("storage size query failed: {}", sanitize_sqlx_error(&e)))?;

    Ok((
        row.try_get("db_size").map_err(|e| e.to_string())?,
        row.try_get("table_size").map_err(|e| e.to_string())?,
        row.try_get("index_size").map_err(|e| e.to_string())?,
    ))
}

/// Safely removes ONLY `is_synthetic = true` data inside a transaction; refuses without confirmation.
pub async fn cleanup_synthetic_data(
    pool: &PgPool,
    db_cfg: &DbConfig,
    explicit_synthetic_env: bool,
    allow_remote_dev: bool,
    confirmed: bool,
) -> Result<CleanupReport, String> {
    ensure_synthetic_env_safe(db_cfg, explicit_synthetic_env, allow_remote_dev)?;
    if !confirmed {
        return Err("refused: destructive cleanup requires explicit --confirm-cleanup".to_owned());
    }

    let mut tx = pool
        .begin()
        .await
        .map_err(|e| format!("cleanup tx begin failed: {}", sanitize_sqlx_error(&e)))?;

    sqlx::query("SELECT pg_catalog.set_config('verifystack.allow_retention', 'on', true), pg_catalog.set_config('statement_timeout', '300000', true)")
        .execute(&mut *tx)
        .await
        .map_err(|e| format!("allow_retention failed: {}", sanitize_sqlx_error(&e)))?;

    let del_obs = sqlx::query(
        "DELETE FROM verifystack.probe_observations WHERE run_id IN (SELECT id FROM verifystack.runs WHERE is_synthetic = true)",
    )
    .execute(&mut *tx)
    .await
    .map_err(|e| e.to_string())?
    .rows_affected();

    let _ = sqlx::query(
        "DELETE FROM verifystack.evidence_signatures WHERE run_id IN (SELECT id FROM verifystack.runs WHERE is_synthetic = true)",
    )
    .execute(&mut *tx)
    .await
    .map_err(|e| e.to_string())?;

    let del_res = sqlx::query("DELETE FROM verifystack.run_results WHERE is_synthetic = true")
        .execute(&mut *tx)
        .await
        .map_err(|e| e.to_string())?
        .rows_affected();

    let _ = sqlx::query(
        "UPDATE verifystack.execution_slots SET assigned_run_id = NULL WHERE assigned_run_id IN (SELECT id FROM verifystack.runs WHERE is_synthetic = true)",
    )
    .execute(&mut *tx)
    .await
    .map_err(|e| e.to_string())?;

    let _ = sqlx::query(
        "DELETE FROM verifystack.active_target_slots WHERE run_id IN (SELECT id FROM verifystack.runs WHERE is_synthetic = true)",
    )
    .execute(&mut *tx)
    .await
    .map_err(|e| e.to_string())?;

    let del_runs = sqlx::query("DELETE FROM verifystack.runs WHERE is_synthetic = true")
        .execute(&mut *tx)
        .await
        .map_err(|e| e.to_string())?
        .rows_affected();

    let del_audit = sqlx::query(
        "DELETE FROM verifystack.audit_events
         WHERE is_synthetic = true
            OR org_id IN (SELECT id FROM verifystack.organizations WHERE is_synthetic = true)
            OR project_id IN (SELECT id FROM verifystack.projects WHERE is_synthetic = true)",
    )
    .execute(&mut *tx)
    .await
    .map_err(|e| e.to_string())?
    .rows_affected();

    for sql in [
        "DELETE FROM verifystack.deployments WHERE is_synthetic = true",
        "DELETE FROM verifystack.ci_tokens WHERE project_id IN (SELECT id FROM verifystack.projects WHERE is_synthetic = true)",
        "DELETE FROM verifystack.rule_version_approvals WHERE project_id IN (SELECT id FROM verifystack.projects WHERE is_synthetic = true)",
        "DELETE FROM verifystack.rule_versions WHERE project_id IN (SELECT id FROM verifystack.projects WHERE is_synthetic = true)",
        "DELETE FROM verifystack.rules WHERE project_id IN (SELECT id FROM verifystack.projects WHERE is_synthetic = true)",
        "DELETE FROM verifystack.actor_versions WHERE project_id IN (SELECT id FROM verifystack.projects WHERE is_synthetic = true)",
        "DELETE FROM verifystack.target_approvals WHERE project_id IN (SELECT id FROM verifystack.projects WHERE is_synthetic = true)",
        "DELETE FROM verifystack.runner_assignments WHERE project_id IN (SELECT id FROM verifystack.projects WHERE is_synthetic = true)",
        "DELETE FROM verifystack.runner_principals WHERE runner_id = 'syn-runner-disabled-01'",
        "DELETE FROM verifystack.target_versions WHERE project_id IN (SELECT id FROM verifystack.projects WHERE is_synthetic = true)",
        "DELETE FROM verifystack.project_members WHERE project_id IN (SELECT id FROM verifystack.projects WHERE is_synthetic = true)",
        "DELETE FROM verifystack.projects WHERE is_synthetic = true",
        "DELETE FROM verifystack.memberships WHERE org_id IN (SELECT id FROM verifystack.organizations WHERE is_synthetic = true)",
        "DELETE FROM verifystack.users WHERE is_synthetic = true",
    ] {
        sqlx::query(sql)
            .execute(&mut *tx)
            .await
            .map_err(|e| format!("cleanup step failed ({sql}): {e}"))?;
    }

    let del_orgs = sqlx::query("DELETE FROM verifystack.organizations WHERE is_synthetic = true")
        .execute(&mut *tx)
        .await
        .map_err(|e| e.to_string())?
        .rows_affected();

    let rem_orgs: i64 = sqlx::query_scalar(
        "SELECT COUNT(*)::int8 FROM verifystack.organizations WHERE is_synthetic = false",
    )
    .fetch_one(&mut *tx)
    .await
    .map_err(|e| e.to_string())?;
    let rem_runs: i64 = sqlx::query_scalar(
        "SELECT COUNT(*)::int8 FROM verifystack.runs WHERE is_synthetic = false",
    )
    .fetch_one(&mut *tx)
    .await
    .map_err(|e| e.to_string())?;

    tx.commit().await.map_err(|e| e.to_string())?;

    Ok(CleanupReport {
        deleted_runs: del_runs,
        deleted_observations: del_obs,
        deleted_results: del_res,
        deleted_audit_events: del_audit,
        deleted_orgs: del_orgs,
        remaining_non_synthetic_orgs: rem_orgs,
        remaining_non_synthetic_runs: rem_runs,
    })
}

async fn stream_csv_batches(
    pool: &PgPool,
    copy_sql: &'static str,
    total_rows: usize,
    batch_size: usize,
    mut write_row: impl FnMut(usize, &mut Vec<u8>),
) -> Result<(), String> {
    let mut offset = 0usize;
    let mut buf: Vec<u8> = Vec::with_capacity(batch_size * 192);
    while offset < total_rows {
        let end = (offset + batch_size).min(total_rows);
        buf.clear();
        for idx in offset..end {
            write_row(idx, &mut buf);
        }
        let mut conn = pool
            .acquire()
            .await
            .map_err(|e| format!("pool acquire failed: {}", sanitize_sqlx_error(&e)))?;
        let mut copy = conn
            .copy_in_raw(copy_sql)
            .await
            .map_err(|e| format!("COPY start failed ({copy_sql}): {e}"))?;
        copy.send(buf.as_slice())
            .await
            .map_err(|e| format!("COPY send failed ({copy_sql}): {e}"))?;
        copy.finish()
            .await
            .map_err(|e| format!("COPY finish failed ({copy_sql}): {e}"))?;
        offset = end;
    }
    Ok(())
}

fn write_csv_row(buf: &mut Vec<u8>, fields: &[&str]) {
    for (idx, field) in fields.iter().enumerate() {
        if idx > 0 {
            buf.push(b',');
        }
        push_csv_field(buf, field);
    }
    buf.push(b'\n');
}

fn write_csv_row_opts(buf: &mut Vec<u8>, fields: &[Option<&str>]) {
    for (idx, field) in fields.iter().enumerate() {
        if idx > 0 {
            buf.push(b',');
        }
        if let Some(val) = field {
            push_csv_field(buf, val);
        }
    }
    buf.push(b'\n');
}

fn push_csv_field(buf: &mut Vec<u8>, val: &str) {
    buf.push(b'"');
    for b in val.as_bytes() {
        if *b == b'"' {
            buf.push(b'"');
        }
        buf.push(*b);
    }
    buf.push(b'"');
}

fn fmt_ts(ts: OffsetDateTime) -> String {
    let mut s = String::with_capacity(24);
    let _ = write!(
        s,
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        ts.year(),
        u8::from(ts.month()),
        ts.day(),
        ts.hour(),
        ts.minute(),
        ts.second()
    );
    s
}
