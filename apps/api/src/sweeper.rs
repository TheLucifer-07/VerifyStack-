use serde_json::json;
use sqlx::{PgPool, Row};
use time::OffsetDateTime;
use uuid::Uuid;

use vs_evidence::{canonicalize_serializable, sha256_hex};

use crate::db::sanitize_sqlx_error;
use crate::error::DatabaseError;
use crate::pg_auth::{insert_audit_event, PgTxContext, PgTxScope};
use crate::queue::release_slots_in_tx;

/// Bounded recovery sweeper metrics (`W05.3`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SweeperReport {
    pub expired_queued: usize,
    pub expired_running: usize,
}

/// Atomically sweeps expired `QUEUED` (`queue_expires_at <= now()`) and stale `RUNNING`
/// (`lease_expires_at <= now() OR deadline_at <= now()`) runs into terminal `ERROR`,
/// writes `run_results`, releases both global `execution_slots` and `active_target_slots`,
/// and logs sanitized `audit_events`.
pub async fn sweep_expired_runs(
    pool: &PgPool,
    batch_limit: i64,
) -> Result<SweeperReport, DatabaseError> {
    let limit = batch_limit.clamp(1, 100);
    let mut report = SweeperReport::default();

    let mut tx = PgTxContext::begin(pool, PgTxScope::Sweeper).await?;

    // 1. Sweep expired QUEUED runs cleanly into terminal ERROR (no slot release needed).
    let queued_rows = sqlx::query(
        "SELECT id, org_id, project_id, rule_version_id, plan_hash
         FROM verifystack.runs
         WHERE state = 'QUEUED' AND queue_expires_at <= pg_catalog.now()
         ORDER BY created_at ASC, id ASC
         FOR UPDATE SKIP LOCKED
         LIMIT $1",
    )
    .bind(limit)
    .fetch_all(&mut *tx)
    .await
    .map_err(|e| sanitize_sqlx_error(&e))?;

    for row in queued_rows {
        let run_id: Uuid = row.try_get("id").map_err(|e| sanitize_sqlx_error(&e))?;
        let org_id: Uuid = row.try_get("org_id").map_err(|e| sanitize_sqlx_error(&e))?;
        let project_id: Uuid = row
            .try_get("project_id")
            .map_err(|e| sanitize_sqlx_error(&e))?;
        let plan_hash: String = row
            .try_get("plan_hash")
            .map_err(|e| sanitize_sqlx_error(&e))?;

        let reason = "QUEUE_EXPIRED";
        sqlx::query(
            "UPDATE verifystack.runs
             SET state = 'ERROR',
                 terminal_reason = $2,
                 terminal_at = pg_catalog.now()
             WHERE id = $1 AND state = 'QUEUED'",
        )
        .bind(run_id)
        .bind(reason)
        .execute(&mut *tx)
        .await
        .map_err(|e| sanitize_sqlx_error(&e))?;

        insert_sweeper_error_result(&mut tx, run_id, project_id, None, &plan_hash, reason).await?;
        insert_audit_event(
            &mut tx,
            org_id,
            Some(project_id),
            "system:sweeper",
            "run.queue_expired",
            &format!("run:{run_id}"),
            json!({ "terminal_reason": reason }),
        )
        .await?;
        report.expired_queued += 1;
    }

    // 2. Sweep stale/expired RUNNING runs & release both global slot and per-target slot.
    let running_rows = sqlx::query(
        "SELECT id, org_id, project_id, attempt_id, plan_hash,
                lease_expires_at, deadline_at, pg_catalog.now() AS db_now
         FROM verifystack.runs
         WHERE state = 'RUNNING'
           AND (lease_expires_at <= pg_catalog.now() OR deadline_at <= pg_catalog.now())
         ORDER BY claimed_at ASC, id ASC
         FOR UPDATE SKIP LOCKED
         LIMIT $1",
    )
    .bind(limit)
    .fetch_all(&mut *tx)
    .await
    .map_err(|e| sanitize_sqlx_error(&e))?;

    for row in running_rows {
        let run_id: Uuid = row.try_get("id").map_err(|e| sanitize_sqlx_error(&e))?;
        let org_id: Uuid = row.try_get("org_id").map_err(|e| sanitize_sqlx_error(&e))?;
        let project_id: Uuid = row
            .try_get("project_id")
            .map_err(|e| sanitize_sqlx_error(&e))?;
        let attempt_id: Option<Uuid> = row
            .try_get("attempt_id")
            .map_err(|e| sanitize_sqlx_error(&e))?;
        let plan_hash: String = row
            .try_get("plan_hash")
            .map_err(|e| sanitize_sqlx_error(&e))?;
        let deadline_at: OffsetDateTime = row
            .try_get("deadline_at")
            .map_err(|e| sanitize_sqlx_error(&e))?;
        let db_now: OffsetDateTime = row.try_get("db_now").map_err(|e| sanitize_sqlx_error(&e))?;

        let reason = if db_now >= deadline_at {
            "DEADLINE_EXPIRED"
        } else {
            "LEASE_EXPIRED"
        };

        sqlx::query(
            "UPDATE verifystack.runs
             SET state = 'ERROR',
                 terminal_reason = $2,
                 terminal_at = pg_catalog.now()
             WHERE id = $1 AND state = 'RUNNING'",
        )
        .bind(run_id)
        .bind(reason)
        .execute(&mut *tx)
        .await
        .map_err(|e| sanitize_sqlx_error(&e))?;

        insert_sweeper_error_result(&mut tx, run_id, project_id, attempt_id, &plan_hash, reason)
            .await?;
        release_slots_in_tx(&mut tx, run_id).await?;
        insert_audit_event(
            &mut tx,
            org_id,
            Some(project_id),
            "system:sweeper",
            "run.swept_expired",
            &format!("run:{run_id}"),
            json!({
                "attempt_id": attempt_id,
                "terminal_reason": reason,
            }),
        )
        .await?;
        report.expired_running += 1;
    }

    tx.commit().await.map_err(|e| sanitize_sqlx_error(&e))?;
    Ok(report)
}

async fn insert_sweeper_error_result(
    tx: &mut sqlx::Transaction<'static, sqlx::Postgres>,
    run_id: Uuid,
    project_id: Uuid,
    attempt_id: Option<Uuid>,
    plan_hash: &str,
    reason: &str,
) -> Result<(), DatabaseError> {
    let evidence_json = json!({
        "run_id": run_id,
        "project_id": project_id,
        "attempt_id": attempt_id,
        "plan_hash": plan_hash,
        "outcome": "ERROR",
        "reason": reason,
        "observed_violation": false,
        "sweeper_recovered": true,
    });
    let canon =
        canonicalize_serializable(&evidence_json).map_err(|_| DatabaseError::IntegrityViolation)?;
    let evidence_hash = sha256_hex(canon.as_bytes());

    sqlx::query(
        "INSERT INTO verifystack.run_results
            (run_id, project_id, attempt_id, outcome, reason, observed_violation,
             evidence_json, evidence_hash, signing_status)
         VALUES ($1, $2, $3, 'ERROR', $4, false, $5, $6, 'unsigned')",
    )
    .bind(run_id)
    .bind(project_id)
    .bind(attempt_id)
    .bind(reason)
    .bind(evidence_json)
    .bind(evidence_hash)
    .execute(&mut **tx)
    .await
    .map_err(|e| sanitize_sqlx_error(&e))?;
    Ok(())
}
