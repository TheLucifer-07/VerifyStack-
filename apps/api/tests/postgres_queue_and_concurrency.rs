mod postgres_common;

use std::sync::Arc;

use axum::body::Body;
use axum::http::{header::AUTHORIZATION, Request, StatusCode};
use http_body_util::BodyExt;
use sqlx::PgPool;
use tower::ServiceExt;
use uuid::Uuid;
use vs_api::{
    build_pg_internal_router, build_pg_public_router, generate_runner_token, sweep_expired_runs,
    ApiError, CompleteJobRequest, CreateRunRequest, HeartbeatRequest, OrganizationScope,
    PgQueueService, ProjectScope, RunListPage, RunSummary, RunnerId, RunnerOperationScope,
    TargetId, MAX_QUEUED_RUNS,
};
use vs_core::{
    ActorAlias, ActorIdentityObservation, ContextContract, ContextObservation, ContextSnapshot,
    ExecutionPlan, ProbeKind, ProbeObservation, RelativePath, RunObservations, TenantIsolationRule,
};

use postgres_common::{
    must_err, seed_multi_tenant_fixture, valid_synthetic_rule_json, EphemeralJwtKey,
    EphemeralPostgres, MockJwksSource, SeededTenantIds, TestCognitoClaims, TEST_SCHEDULER_PW,
};

const ISSUER: &str = "https://cognito-idp.us-east-1.amazonaws.com/us-east-1_VerifyStack";
const CLIENT_ID: &str = "client-app-001";

fn make_observations(attempt_id: Uuid, p3_vulnerable_200: bool) -> RunObservations {
    let rule =
        TenantIsolationRule::from_json_bytes(valid_synthetic_rule_json().to_string().as_bytes())
            .unwrap_or_else(|e| panic!("{e}"));
    let plan = ExecutionPlan::from_rule(&rule).unwrap_or_else(|e| panic!("{e}"));
    let att_str = attempt_id.to_string();

    let ok_ctrl = |ordinal: u8| -> ProbeObservation {
        let step = &plan.probes[usize::from(ordinal - 1)];
        ProbeObservation {
            ordinal,
            kind: step.kind,
            actor: step.actor.clone(),
            path: step.path.clone(),
            attempt_id: Some(att_str.clone()),
            status: Some(200),
            control_ok: Some(true),
            denial_match: None,
            protected_marker_seen: None,
            inspection_complete: true,
            unsupported_media_type: false,
            truncated_or_malformed: false,
            latency_ms: 4,
            transport_error: None,
        }
    };

    let p3 = ProbeObservation {
        ordinal: 3,
        kind: ProbeKind::NegativeCrossTenant,
        actor: ActorAlias::parse("TENANT_A").unwrap_or_else(|e| panic!("{e}")),
        path: RelativePath::parse("owner_path", "/api/invoices/inv_b_001")
            .unwrap_or_else(|e| panic!("{e}")),
        attempt_id: Some(att_str.clone()),
        status: Some(if p3_vulnerable_200 { 200 } else { 403 }),
        control_ok: None,
        denial_match: Some(!p3_vulnerable_200),
        protected_marker_seen: Some(p3_vulnerable_200),
        inspection_complete: true,
        unsupported_media_type: false,
        truncated_or_malformed: false,
        latency_ms: 5,
        transport_error: None,
    };

    let snap = ContextSnapshot {
        expected_contract: ContextContract::FixtureIdentityV1,
        verified_trusted_source: true,
        owner: ActorIdentityObservation {
            alias: ActorAlias::parse("TENANT_B").unwrap_or_else(|e| panic!("{e}")),
            subject: "sub_b".to_owned(),
            tenant_id: "tenant_b".to_owned(),
            active: true,
            expired: false,
            fixture_revision: "fix-1".to_owned(),
            deployment_revision: "rev-2026-12-18-01".to_owned(),
        },
        challenger: ActorIdentityObservation {
            alias: ActorAlias::parse("TENANT_A").unwrap_or_else(|e| panic!("{e}")),
            subject: "sub_a".to_owned(),
            tenant_id: "tenant_a".to_owned(),
            active: true,
            expired: false,
            fixture_revision: "fix-1".to_owned(),
            deployment_revision: "rev-2026-12-18-01".to_owned(),
        },
    };

    RunObservations {
        attempt_id: Some(att_str.clone()),
        context: ContextObservation {
            pre: Some(snap.clone()),
            post: Some(snap),
            pre_error: None,
            post_error: None,
        },
        probes: vec![ok_ctrl(1), ok_ctrl(2), p3, ok_ctrl(4), ok_ctrl(5)],
        execution_error: None,
    }
}

async fn setup_runner(
    admin_pool: &PgPool,
    runner_name: &str,
    org_id: Uuid,
    assignments: &[(Uuid, Uuid)],
) -> (vs_api::IssuedRunnerToken, vs_api::RunnerPrincipal) {
    let first = assignments[0];
    let (tok, rec) = generate_runner_token(
        RunnerId::parse(runner_name).unwrap_or_else(|e| panic!("{e}")),
        OrganizationScope::parse(&org_id.to_string()).unwrap_or_else(|e| panic!("{e}")),
        ProjectScope::parse(&first.0.to_string()).unwrap_or_else(|e| panic!("{e}")),
        TargetId::parse(&first.1.to_string()).unwrap_or_else(|e| panic!("{e}")),
        None,
        vec![
            RunnerOperationScope::ClaimExecutionJobs,
            RunnerOperationScope::HeartbeatExecution,
            RunnerOperationScope::SubmitExecutionObservations,
        ],
    )
    .unwrap_or_else(|e| panic!("{e}"));

    sqlx::query(
        "INSERT INTO verifystack.runner_principals (runner_id, org_id, secret_digest) VALUES ($1, $2, $3)",
    )
    .bind(rec.runner_id.as_str())
    .bind(org_id)
    .bind(rec.secret_digest.as_slice())
    .execute(admin_pool)
    .await
    .unwrap_or_else(|e| panic!("{e}"));

    for (proj_id, target_id) in assignments {
        sqlx::query(
            "INSERT INTO verifystack.runner_assignments
                (id, runner_id, org_id, project_id, target_version_id, allowed_ops, active, expires_at)
             VALUES ($1, $2, $3, $4, $5, ARRAY['claim_execution_jobs','heartbeat_execution','submit_execution_observations']::verifystack.runner_op_scope[], true, now() + interval '1 day')",
        )
        .bind(Uuid::new_v4())
        .bind(rec.runner_id.as_str())
        .bind(org_id)
        .bind(proj_id)
        .bind(target_id)
        .execute(admin_pool)
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    }

    let principal = vs_api::RunnerPrincipal::new(
        rec.runner_id,
        rec.org_id,
        rec.assigned_project_id,
        rec.assigned_target_id,
        None,
        rec.allowed_operations.into_iter().collect(),
    )
    .unwrap_or_else(|e| panic!("{e}"));
    (tok, principal)
}

fn admin_human_principal(now: u64) -> vs_api::AuthenticatedPrincipal {
    let mut scopes = std::collections::BTreeSet::new();
    scopes.insert("openid".to_owned());
    vs_api::AuthenticatedPrincipal::Human(
        vs_api::HumanPrincipal::new(
            ISSUER.to_owned(),
            "u-admin".to_owned(),
            CLIENT_ID.to_owned(),
            scopes,
            now + 3600,
        )
        .unwrap_or_else(|e| panic!("{e}")),
    )
}

fn org_b_human_principal(now: u64) -> vs_api::AuthenticatedPrincipal {
    let mut scopes = std::collections::BTreeSet::new();
    scopes.insert("openid".to_owned());
    vs_api::AuthenticatedPrincipal::Human(
        vs_api::HumanPrincipal::new(
            ISSUER.to_owned(),
            "u-org-b".to_owned(),
            CLIENT_ID.to_owned(),
            scopes,
            now + 3600,
        )
        .unwrap_or_else(|e| panic!("{e}")),
    )
}

async fn add_distinct_target_for_proj_a1(
    admin_pool: &PgPool,
    ids: &SeededTenantIds,
    suffix: &str,
    origin: &str,
) -> (Uuid, Uuid) {
    let tv_id = Uuid::new_v4();
    let dep_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO verifystack.target_versions
            (id, project_id, target_key, concurrency_target_key, version, profile, origin, policy_json, hash)
         VALUES ($1, $2, $3, $4, 1, 'local', $5, '{\"allowed_paths\":[\"/api/invoices/inv_a_001\",\"/api/invoices/inv_b_001\"]}'::jsonb, $6)",
    )
    .bind(tv_id)
    .bind(ids.proj_a1)
    .bind(format!("target-{suffix}"))
    .bind(format!("local:{origin}"))
    .bind(origin)
    .bind("e".repeat(64))
    .execute(admin_pool)
    .await
    .unwrap_or_else(|e| panic!("{e}"));

    sqlx::query(
        "INSERT INTO verifystack.target_approvals
            (id, project_id, target_version_id, approver_user_id, authorization_ref, approved_at, expires_at)
         VALUES ($1, $2, $3, $4, 'AUTH-EXTRA', now(), now() + interval '30 days')",
    )
    .bind(Uuid::new_v4())
    .bind(ids.proj_a1)
    .bind(tv_id)
    .bind(ids.user_admin)
    .execute(admin_pool)
    .await
    .unwrap_or_else(|e| panic!("{e}"));

    sqlx::query(
        "INSERT INTO verifystack.deployments
            (id, project_id, target_version_id, artifact_digest, revision, source, provenance_status)
         VALUES ($1, $2, $3, $4, 'rev-2026-12-18-01', 'local-fixture', 'trusted_controller')",
    )
    .bind(dep_id)
    .bind(ids.proj_a1)
    .bind(tv_id)
    .bind("f".repeat(64))
    .execute(admin_pool)
    .await
    .unwrap_or_else(|e| panic!("{e}"));

    (tv_id, dep_id)
}

#[tokio::test]
async fn w05_idempotency_queue_capacity_50_and_cursor_pagination_hold() {
    let pg = EphemeralPostgres::start(false, "");
    let (runtime_pool, _mig, admin_pool) = pg.connect_and_migrate_all().await;
    let ids = seed_multi_tenant_fixture(&admin_pool, ISSUER).await;
    let now = 1_700_000_000u64;

    let queue = PgQueueService::new(runtime_pool.clone());
    let admin = admin_human_principal(now);
    let org_b_admin = org_b_human_principal(now);

    let req_a1 = |idem: &str| CreateRunRequest {
        org_id: ids.org_a,
        rule_version_id: ids.rule_version_a1,
        target_version_id: ids.target_a1,
        owner_actor_version_id: ids.actor_b_a1,
        challenger_actor_version_id: ids.actor_a_a1,
        deployment_id: ids.deployment_a1,
        idempotency_key: idem.to_owned(),
    };

    // 1. Concurrent idempotent submit returns same run_id and only 1 row.
    let idem_req_1 = req_a1("idem-concurrent");
    let idem_req_2 = req_a1("idem-concurrent");
    let (r1, r2) = tokio::join!(
        queue.create_verification_run(&admin, ids.proj_a1, &idem_req_1, now),
        queue.create_verification_run(&admin, ids.proj_a1, &idem_req_2, now),
    );
    let (s1, c1) = r1.unwrap_or_else(|e| panic!("{e}"));
    let (s2, c2) = r2.unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(s1.run_id, s2.run_id);
    assert!(c1 != c2, "one caller must create and the other replay");

    // 2. Same idempotency_key with different payload must return 409 Conflict.
    let bad_reuse = CreateRunRequest {
        owner_actor_version_id: ids.actor_a_a1,
        challenger_actor_version_id: ids.actor_b_a1,
        ..req_a1("idem-concurrent")
    };
    let conflict = must_err(
        queue
            .create_verification_run(&admin, ids.proj_a1, &bad_reuse, now)
            .await,
        "reused idempotency key with changed actors must conflict",
    );
    assert!(matches!(
        conflict,
        ApiError::Unprocessable(_) | ApiError::Conflict(_)
    ));

    // Differently hashed payload with valid actors triggers 409 Conflict!
    let (t2_id, d2_id) =
        add_distinct_target_for_proj_a1(&admin_pool, &ids, "t2", "http://127.0.0.1:8083").await;
    let diff_target_reuse = CreateRunRequest {
        target_version_id: t2_id,
        deployment_id: d2_id,
        ..req_a1("idem-concurrent")
    };
    let conflict2 = must_err(
        queue
            .create_verification_run(&admin, ids.proj_a1, &diff_target_reuse, now)
            .await,
        "same idempotency key with different target must conflict",
    );
    assert!(matches!(conflict2, ApiError::Conflict(_)));

    // 3. Queue up to MAX_QUEUED_RUNS (50) across Org A + Org B -> 51st fails with QueueCapacityExceeded!
    // Already 1 queued in proj_a1; add 39 more in proj_a1 (= 40 total) and 10 in proj_b1 (= 50 total).
    for i in 2..=40 {
        let (sum, created) = queue
            .create_verification_run(&admin, ids.proj_a1, &req_a1(&format!("q-a-{i}")), now)
            .await
            .unwrap_or_else(|e| panic!("queue a {i} failed: {e}"));
        assert!(created);
        assert_eq!(sum.state, "QUEUED");
    }
    for i in 1..=10 {
        let req_b = CreateRunRequest {
            org_id: ids.org_b,
            rule_version_id: ids.rule_version_b1,
            target_version_id: ids.target_b1,
            owner_actor_version_id: ids.actor_b_b1,
            challenger_actor_version_id: ids.actor_a_b1,
            deployment_id: ids.deployment_b1,
            idempotency_key: format!("q-b-{i}"),
        };
        let (_, created) = queue
            .create_verification_run(&org_b_admin, ids.proj_b1, &req_b, now)
            .await
            .unwrap_or_else(|e| panic!("queue b {i} failed: {e}"));
        assert!(created);
    }

    let cap_err = must_err(
        queue
            .create_verification_run(&admin, ids.proj_a1, &req_a1("q-overflow-51"), now)
            .await,
        "51st queued run across tenants must fail MAX_QUEUED = 50",
    );
    assert_eq!(MAX_QUEUED_RUNS, 50);
    assert!(matches!(
        cap_err,
        ApiError::Database(vs_api::DatabaseError::QueueCapacityExceeded)
    ));

    // Idempotent replay STILL succeeds even while global queue is at 50!
    let (replay_s, replay_created) = queue
        .create_verification_run(&admin, ids.proj_a1, &req_a1("idem-concurrent"), now)
        .await
        .unwrap_or_else(|e| panic!("idempotent replay failed: {e}"));
    assert!(!replay_created);
    assert_eq!(replay_s.run_id, s1.run_id);

    // 4. Cursor pagination across all 40 runs in proj_a1 (`limit = 15`) has zero duplicates/gaps.
    let mut collected: Vec<RunSummary> = Vec::new();
    let mut cursor: Option<String> = None;
    loop {
        let page: RunListPage = queue
            .list_project_runs(&admin, ids.proj_a1, cursor.as_deref(), Some(15), now)
            .await
            .unwrap_or_else(|e| panic!("{e}"));
        collected.extend(page.items);
        if page.next_cursor.is_none() {
            break;
        }
        cursor = page.next_cursor;
    }
    assert_eq!(collected.len(), 40);
    let unique_ids: std::collections::BTreeSet<Uuid> = collected.iter().map(|r| r.run_id).collect();
    assert_eq!(unique_ids.len(), 40);
}

#[tokio::test]
async fn w05_slots_per_target_exclusion_restart_persistence_fencing_sweeper_and_completion() {
    let mut pg = EphemeralPostgres::start(false, "");
    let (runtime_pool, _mig, admin_pool) = pg.connect_and_migrate_all().await;
    let ids = seed_multi_tenant_fixture(&admin_pool, ISSUER).await;
    let now = 1_700_000_000u64;

    let (t2_id, d2_id) =
        add_distinct_target_for_proj_a1(&admin_pool, &ids, "t2", "http://127.0.0.1:8084").await;
    let (t3_id, d3_id) =
        add_distinct_target_for_proj_a1(&admin_pool, &ids, "t3", "http://127.0.0.1:8085").await;

    let (_r1_tok, r1) = setup_runner(
        &admin_pool,
        "runner-alpha",
        ids.org_a,
        &[
            (ids.proj_a1, ids.target_a1),
            (ids.proj_a1, t2_id),
            (ids.proj_a1, t3_id),
        ],
    )
    .await;
    let (_r2_tok, r2) = setup_runner(
        &admin_pool,
        "runner-beta",
        ids.org_a,
        &[
            (ids.proj_a1, ids.target_a1),
            (ids.proj_a1, t2_id),
            (ids.proj_a1, t3_id),
        ],
    )
    .await;

    let queue = PgQueueService::new(runtime_pool.clone());
    let admin = admin_human_principal(now);

    // Queue 2 runs targeting SAME target_a1 + 1 targeting t2 + 1 targeting t3
    let (_run_t1_a, _) = queue
        .create_verification_run(
            &admin,
            ids.proj_a1,
            &CreateRunRequest {
                org_id: ids.org_a,
                rule_version_id: ids.rule_version_a1,
                target_version_id: ids.target_a1,
                owner_actor_version_id: ids.actor_b_a1,
                challenger_actor_version_id: ids.actor_a_a1,
                deployment_id: ids.deployment_a1,
                idempotency_key: "slot-t1-a".to_owned(),
            },
            now,
        )
        .await
        .unwrap_or_else(|e| panic!("{e}"));

    let (run_t1_b, _) = queue
        .create_verification_run(
            &admin,
            ids.proj_a1,
            &CreateRunRequest {
                org_id: ids.org_a,
                rule_version_id: ids.rule_version_a1,
                target_version_id: ids.target_a1,
                owner_actor_version_id: ids.actor_b_a1,
                challenger_actor_version_id: ids.actor_a_a1,
                deployment_id: ids.deployment_a1,
                idempotency_key: "slot-t1-b".to_owned(),
            },
            now,
        )
        .await
        .unwrap_or_else(|e| panic!("{e}"));

    let (run_t2, _) = queue
        .create_verification_run(
            &admin,
            ids.proj_a1,
            &CreateRunRequest {
                org_id: ids.org_a,
                rule_version_id: ids.rule_version_a1,
                target_version_id: t2_id,
                owner_actor_version_id: ids.actor_b_a1,
                challenger_actor_version_id: ids.actor_a_a1,
                deployment_id: d2_id,
                idempotency_key: "slot-t2".to_owned(),
            },
            now,
        )
        .await
        .unwrap_or_else(|e| panic!("{e}"));

    let (run_t3, _) = queue
        .create_verification_run(
            &admin,
            ids.proj_a1,
            &CreateRunRequest {
                org_id: ids.org_a,
                rule_version_id: ids.rule_version_a1,
                target_version_id: t3_id,
                owner_actor_version_id: ids.actor_b_a1,
                challenger_actor_version_id: ids.actor_a_a1,
                deployment_id: d3_id,
                idempotency_key: "slot-t3".to_owned(),
            },
            now,
        )
        .await
        .unwrap_or_else(|e| panic!("{e}"));

    // Concurrent runner claim: r1 and r2 MUST claim at most ONE run on target_a1, plus t2 -> 2 global slots filled!
    let (c1, c2) = tokio::join!(queue.claim_next_job(&r1), queue.claim_next_job(&r2));
    let c1_res = c1.unwrap_or_else(|e| {
        let log = std::fs::read_to_string(pg.root_dir.join("pg.log")).unwrap_or_default();
        panic!("c1 claim error: {e:?}\npg.log:\n{log}");
    });
    let c2_res = c2.unwrap_or_else(|e| {
        let log = std::fs::read_to_string(pg.root_dir.join("pg.log")).unwrap_or_default();
        panic!("c2 claim error: {e:?}\npg.log:\n{log}");
    });
    let claimed_1 = c1_res.unwrap_or_else(|| panic!("c1 expected job"));
    let claimed_2 = c2_res.unwrap_or_else(|| panic!("c2 expected job"));
    assert_ne!(claimed_1.run_id, claimed_2.run_id);
    assert_ne!(
        claimed_1.target_version_id, claimed_2.target_version_id,
        "same target_a1 cannot run twice concurrently"
    );

    // 3rd claim when BOTH global execution_slots are occupied MUST return None even though t3 is QUEUED!
    let c3 = queue
        .claim_next_job(&r1)
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    assert!(
        c3.is_none(),
        "MAX_ACTIVE_RUNS = 2 must prevent 3rd active claim"
    );

    // Heartbeat with wrong attempt_id -> 409 Conflict!
    let bad_hb = must_err(
        queue
            .heartbeat_job(
                &r1,
                claimed_1.run_id,
                &HeartbeatRequest {
                    attempt_id: Uuid::new_v4(),
                },
            )
            .await,
        "wrong attempt_id heartbeat must conflict",
    );
    assert!(matches!(bad_hb, ApiError::Conflict(_)));

    // Valid heartbeat by owning runner (`r1` owns `claimed_1`) succeeds cleanly.
    let hb_ok = queue
        .heartbeat_job(
            &r1,
            claimed_1.run_id,
            &HeartbeatRequest {
                attempt_id: claimed_1.attempt_id,
            },
        )
        .await
        .unwrap_or_else(|e| panic!("valid heartbeat failed: {e}"));
    assert!(hb_ok.lease_expires_at <= hb_ok.deadline_at);

    // Simulate backend + PostgreSQL restart: verify queue, leases, and runs persist!
    runtime_pool.close().await;
    admin_pool.close().await;
    pg.stop_server();
    pg.start_server();
    let runtime_pool_restarted = pg
        .local_db_config("vs_api_runtime", postgres_common::TEST_RUNTIME_PW)
        .connect_runtime_pool()
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    let admin_pool_restarted = pg
        .local_db_config("postgres", postgres_common::TEST_SUPER_PW)
        .connect_runtime_pool()
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    let queue_restarted = PgQueueService::new(runtime_pool_restarted.clone());

    let detail_before_complete = queue_restarted
        .get_run_detail(&admin, claimed_1.run_id, now)
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(detail_before_complete.run.state, "RUNNING");

    // Wrong runner / stale attempt complete_job -> 409 Conflict!
    let stale_attempt_id = Uuid::new_v4();
    let stale_complete = must_err(
        queue_restarted
            .complete_job(
                &r1,
                claimed_1.run_id,
                &CompleteJobRequest {
                    attempt_id: stale_attempt_id,
                    observations: make_observations(stale_attempt_id, false),
                },
            )
            .await,
        "stale attempt completion must conflict",
    );
    assert!(
        matches!(stale_complete, ApiError::Conflict(_)),
        "expected Conflict, got: {stale_complete}"
    );

    // Complete claimed_1 (target_a1) via PASS and claimed_2 (run_t2) via P3 200 disclosure -> FAIL,
    // preserving exact `(runner, claimed_job)` ownership regardless of concurrent claim order.
    let (target_a1_pair, target_t2_pair) = if claimed_1.target_version_id == ids.target_a1 {
        ((&r1, claimed_1), (&r2, claimed_2))
    } else {
        ((&r2, claimed_2), (&r1, claimed_1))
    };

    let pass_resp = queue_restarted
        .complete_job(
            target_a1_pair.0,
            target_a1_pair.1.run_id,
            &CompleteJobRequest {
                attempt_id: target_a1_pair.1.attempt_id,
                observations: make_observations(target_a1_pair.1.attempt_id, false),
            },
        )
        .await
        .unwrap_or_else(|e| panic!("complete PASS failed: {e}"));
    assert_eq!(pass_resp.outcome, "PASS");
    assert!(!pass_resp.observed_violation);
    assert!(!pass_resp.idempotent_replay);

    // Duplicate idempotent completion succeeds safely (`idempotent_replay = true`)!
    let replay_resp = queue_restarted
        .complete_job(
            target_a1_pair.0,
            target_a1_pair.1.run_id,
            &CompleteJobRequest {
                attempt_id: target_a1_pair.1.attempt_id,
                observations: make_observations(target_a1_pair.1.attempt_id, false),
            },
        )
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    assert!(replay_resp.idempotent_replay);
    assert_eq!(replay_resp.evidence_hash, pass_resp.evidence_hash);

    // Authoritative core evaluation on P3 200 response -> FAIL!
    let fail_resp = queue_restarted
        .complete_job(
            target_t2_pair.0,
            target_t2_pair.1.run_id,
            &CompleteJobRequest {
                attempt_id: target_t2_pair.1.attempt_id,
                observations: make_observations(target_t2_pair.1.attempt_id, true),
            },
        )
        .await
        .unwrap_or_else(|e| panic!("complete FAIL failed: {e}"));
    assert_eq!(fail_resp.outcome, "FAIL");
    assert!(fail_resp.observed_violation);
    assert_eq!(target_t2_pair.1.run_id, run_t2.run_id);

    // Both slots MUST now be released so run_t1_b can be claimed cleanly!
    let free_slots: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM verifystack.execution_slots WHERE assigned_run_id IS NULL",
    )
    .fetch_one(&admin_pool_restarted)
    .await
    .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(free_slots, 2);

    // Claim run_t1_b -> expire its lease in DB -> run sweeper (`vs_scheduler` pool!) -> verify transition to ERROR & slot recovery!
    let claimed_3 = queue_restarted
        .claim_next_job(&r1)
        .await
        .unwrap_or_else(|e| panic!("{e}"))
        .unwrap_or_else(|| panic!("expected run_t1_b claim"));
    assert_eq!(claimed_3.run_id, run_t1_b.run_id);

    // Simulate expired lease on claimed_3 and seed an already-expired QUEUED run for sweeper test
    // (`queue_expires_at` is guarded immutable on UPDATE by `trg_runs_state_machine`).
    sqlx::query(
        "UPDATE verifystack.runs SET lease_expires_at = now() - interval '5 seconds' WHERE id = $1",
    )
    .bind(claimed_3.run_id)
    .execute(&admin_pool_restarted)
    .await
    .unwrap_or_else(|e| panic!("{e}"));
    let expired_q_run = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO verifystack.runs
            (id, project_id, org_id, rule_version_id, target_version_id,
             owner_actor_version_id, challenger_actor_version_id, deployment_id,
             concurrency_target_key, plan_hash, request_hash, idempotency_key,
             state, queue_expires_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 'local:http://127.0.0.1:8085', $9, $9, 'expired-q-sweep-1', 'QUEUED', now() - interval '5 seconds')",
    )
    .bind(expired_q_run)
    .bind(ids.proj_a1)
    .bind(ids.org_a)
    .bind(ids.rule_version_a1)
    .bind(t3_id)
    .bind(ids.actor_b_a1)
    .bind(ids.actor_a_a1)
    .bind(d3_id)
    .bind("c".repeat(64))
    .execute(&admin_pool_restarted)
    .await
    .unwrap_or_else(|e| panic!("{e}"));

    let scheduler_pool = pg
        .local_db_config("vs_scheduler", TEST_SCHEDULER_PW)
        .connect_runtime_pool()
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    let swept = sweep_expired_runs(&scheduler_pool, 50)
        .await
        .unwrap_or_else(|e| {
            let log = std::fs::read_to_string(pg.root_dir.join("pg.log")).unwrap_or_default();
            panic!("sweeper failed: {e}\npg.log:\n{log}");
        });
    assert_eq!(swept.expired_running, 1);
    assert_eq!(swept.expired_queued, 1);

    // Swept run rejects late completion from stale runner (`409 Conflict`).
    let late_err = must_err(
        queue_restarted
            .complete_job(
                &r1,
                claimed_3.run_id,
                &CompleteJobRequest {
                    attempt_id: claimed_3.attempt_id,
                    observations: make_observations(claimed_3.attempt_id, false),
                },
            )
            .await,
        "swept run cannot accept late completion",
    );
    assert!(matches!(late_err, ApiError::Conflict(_)));

    // Verify all slots recovered cleanly (`assigned_run_id IS NULL` for both, `active_target_slots` = 0).
    let active_targets: i64 =
        sqlx::query_scalar("SELECT count(*) FROM verifystack.active_target_slots")
            .fetch_one(&admin_pool_restarted)
            .await
            .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(active_targets, 0);

    // Claim remaining FIFO run (`run_t3`) and then test mid-run target_approval revocation on `run_rev`.
    let claimed_t3 = queue_restarted
        .claim_next_job(&r1)
        .await
        .unwrap_or_else(|e| panic!("{e}"))
        .unwrap_or_else(|| panic!("expected FIFO run_t3"));
    assert_eq!(claimed_t3.run_id, run_t3.run_id);
    queue_restarted
        .complete_job(
            &r1,
            claimed_t3.run_id,
            &CompleteJobRequest {
                attempt_id: claimed_t3.attempt_id,
                observations: make_observations(claimed_t3.attempt_id, false),
            },
        )
        .await
        .unwrap_or_else(|e| panic!("{e}"));

    // Mid-run target_approval revocation test: non-violating observations MUST NOT PASS (`INCONCLUSIVE`)!
    let (run_rev, _) = queue_restarted
        .create_verification_run(
            &admin,
            ids.proj_a1,
            &CreateRunRequest {
                org_id: ids.org_a,
                rule_version_id: ids.rule_version_a1,
                target_version_id: ids.target_a1,
                owner_actor_version_id: ids.actor_b_a1,
                challenger_actor_version_id: ids.actor_a_a1,
                deployment_id: ids.deployment_a1,
                idempotency_key: "revoked-midrun".to_owned(),
            },
            now,
        )
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    let claimed_rev = queue_restarted
        .claim_next_job(&r1)
        .await
        .unwrap_or_else(|e| panic!("{e}"))
        .unwrap_or_else(|| panic!("expected claimed_rev"));
    assert_eq!(claimed_rev.run_id, run_rev.run_id);

    sqlx::query("UPDATE verifystack.target_approvals SET revoked_at = now() WHERE id = $1")
        .bind(ids.target_approval_a1)
        .execute(&admin_pool_restarted)
        .await
        .unwrap_or_else(|e| panic!("{e}"));

    let rev_complete = queue_restarted
        .complete_job(
            &r1,
            claimed_rev.run_id,
            &CompleteJobRequest {
                attempt_id: claimed_rev.attempt_id,
                observations: make_observations(claimed_rev.attempt_id, false),
            },
        )
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    assert_ne!(
        rev_complete.outcome, "PASS",
        "revoked approval must block PASS"
    );
    assert_eq!(rev_complete.outcome, "INCONCLUSIVE");

    // Verify public Axum GET /v1/runs/{run_id} returns persisted detail & zero leaked secrets.
    let real_now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let key = EphemeralJwtKey::generate_p256("kid-w05-q");
    let jwks = Arc::new(MockJwksSource::with_keys(&[&key]));
    let state = pg.build_pg_api_state(runtime_pool_restarted, jwks, real_now);
    let pub_app = build_pg_public_router(state.clone());
    let _int_app = build_pg_internal_router(state.clone());
    let admin_jwt = key.sign_claims(&TestCognitoClaims {
        iss: ISSUER.to_owned(),
        sub: "u-admin".to_owned(),
        exp: real_now + 600,
        nbf: None,
        iat: Some(real_now - 5),
        token_use: "access".to_owned(),
        client_id: CLIENT_ID.to_owned(),
        scope: Some("openid profile".to_owned()),
        aud: None,
    });
    let detail_resp = pub_app
        .oneshot(
            Request::builder()
                .uri(format!("/v1/runs/{}", target_a1_pair.1.run_id))
                .header(AUTHORIZATION, format!("Bearer {admin_jwt}"))
                .body(Body::empty())
                .unwrap_or_else(|e| panic!("{e}")),
        )
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(detail_resp.status(), StatusCode::OK);
    let bytes = detail_resp
        .into_body()
        .collect()
        .await
        .unwrap_or_else(|e| panic!("{e}"))
        .to_bytes();
    let body_text = String::from_utf8_lossy(&bytes);
    assert!(body_text.contains("PASS"));
    assert!(!body_text.contains("synthetic-local-"));
    admin_pool_restarted.close().await;
    scheduler_pool.close().await;
    state.pool.close().await;
}
