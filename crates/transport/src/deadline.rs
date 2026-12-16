use std::time::Duration;
use tokio::time::Instant;

/// Single monotonic execution deadline shared across pre-context, probes P1..P5, streaming,
/// inspection, and post-context verification.
#[derive(Debug, Clone, Copy)]
pub struct RunDeadline {
    started_at: Instant,
    deadline: Instant,
}

impl RunDeadline {
    /// Starts a new monotonic run deadline anchored at `Instant::now()`.
    pub fn start(total_budget: Duration) -> Self {
        let started_at = Instant::now();
        let deadline = started_at.checked_add(total_budget).unwrap_or(started_at);
        Self {
            started_at,
            deadline,
        }
    }

    /// Returns elapsed wall-clock milliseconds since verification started (capped at `u64::MAX`).
    pub fn elapsed_ms(&self) -> u64 {
        u64::try_from(self.started_at.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    /// Returns the remaining monotonic budget for the whole run, or `None` if already expired.
    pub fn remaining_run_budget(&self) -> Option<Duration> {
        let now = Instant::now();
        if now >= self.deadline {
            None
        } else {
            Some(self.deadline.saturating_duration_since(now))
        }
    }

    /// Returns `true` if the overall monotonic run deadline has elapsed.
    pub fn is_expired(&self) -> bool {
        self.remaining_run_budget().is_none()
    }

    /// Computes the effective monotonic deadline for a single operation:
    /// `min(now + per_op_timeout, run_deadline)`, or `None` if the run budget is exhausted.
    pub fn operation_deadline(&self, per_op_timeout: Duration) -> Option<Instant> {
        let remaining = self.remaining_run_budget()?;
        let effective = remaining.min(per_op_timeout);
        Instant::now().checked_add(effective)
    }

    /// Computes the effective duration remaining for a single operation.
    pub fn effective_op_budget(&self, per_op_timeout: Duration) -> Option<Duration> {
        self.remaining_run_budget()
            .map(|remaining| remaining.min(per_op_timeout))
    }
}
