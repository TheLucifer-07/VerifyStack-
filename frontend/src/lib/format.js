export const verdicts = ["PASS", "FAIL", "INCONCLUSIVE", "ERROR"];

export const short = (h) =>
  typeof h === "string" && h.length >= 16
    ? h.slice(0, 8) + "…" + h.slice(-8)
    : h || "—";

export function parseTimestampMs(t) {
  if (typeof t === "string" || typeof t === "number") {
    const parsed = Date.parse(t);
    return Number.isFinite(parsed) ? parsed : NaN;
  }
  if (Array.isArray(t) && t.length >= 6) {
    const [year, ordinalDay, hour, minute, second, nanos = 0, offH = 0, offM = 0, offS = 0] = t;
    const utcMs =
      Date.UTC(year, 0, 1, hour, minute, second, Math.floor(nanos / 1e6)) +
      (ordinalDay - 1) * 86400000 -
      ((offH * 3600 + offM * 60 + offS) * 1000);
    return Number.isFinite(utcMs) ? utcMs : NaN;
  }
  return NaN;
}

export function ago(t) {
  const parsed = parseTimestampMs(t);
  if (!Number.isFinite(parsed)) return "—";
  const m = Math.floor((Date.now() - parsed) / 60000);
  return m < 1
    ? "Just now"
    : m < 60
      ? m + " min ago"
      : m < 1440
        ? Math.floor(m / 60) + "h ago"
        : Math.floor(m / 1440) + "d ago";
}

export const duration = (r) => {
  const end = parseTimestampMs(r?.completed_at);
  const start = parseTimestampMs(r?.started_at);
  if (!Number.isFinite(end) || !Number.isFinite(start) || end < start)
    return "—";
  return ((end - start) / 1000).toFixed(1) + "s";
};

export const allowed = (r) => r?.source === "hosted" && r?.outcome === "PASS";

export function gate(rows, rules) {
  const required = rules.map((rule) =>
    rows.find((r) => r.source === "hosted" && r.rule_key === rule.rule_key),
  );
  const counts = verdicts.map(
    (v) => required.filter((r) => r?.outcome === v).length,
  );
  const status =
    required.length && required.every((r) => r && allowed(r))
      ? "Promotable"
      : "Blocked";
  return {
    counts,
    status,
    explanation:
      required
        .map((r, i) =>
          !r
            ? rules[i].rule_key + " missing"
            : allowed(r)
              ? ""
              : r.rule_key + " · " + r.outcome,
        )
        .filter(Boolean)
        .join("  /  ") || "Every required rule passed in hosted verification.",
  };
}

function sortJsonValue(value) {
  if (Array.isArray(value)) return value.map(sortJsonValue);
  if (value && typeof value === "object") {
    const out = {};
    for (const key of Object.keys(value).sort()) {
      if (value[key] !== undefined) out[key] = sortJsonValue(value[key]);
    }
    return out;
  }
  return value;
}

export function canonicalJson(value) {
  return JSON.stringify(sortJsonValue(value));
}

export async function sha256Hex(text) {
  const bytes = new TextEncoder().encode(text);
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return Array.from(new Uint8Array(digest), (n) =>
    n.toString(16).padStart(2, "0"),
  ).join("");
}

export const REASON_COPY = {
  EXPECTED_DENIAL_OBSERVED: [
    "Expected denial observed",
    "Both actors could read their own resources. The cross-tenant request returned the expected structured denial.",
    "No action required.",
  ],
  DENIAL_STATUS_VIOLATION: [
    "Cross-tenant request returned unexpected success",
    "Challenger actor received an allowed status for Owner's resource instead of the expected denial. Check the ownership and policy check on this route.",
    "Verify route authorization and Cedar policy enforcement before retrying.",
  ],
  PROTECTED_MARKER_LEAK: [
    "Protected tenant marker exposed",
    "A protected tenant marker appeared in the cross-tenant response body.",
    "Block release immediately and fix tenant data filtering on the endpoint.",
  ],
  CONTROL_PROBE_FAILED: [
    "Control probe failed",
    "Owner or Challenger could not read its own baseline fixture resource.",
    "Verify actor credentials, fixture seeding, and target health before retrying.",
  ],
  INVALID_CONTEXT: [
    "Execution context invalid",
    "Pre-run or post-run context validation failed (actor binding, tenant isolation, or target approval changed).",
    "Verify actor binding, fixture identities, and target/rule approval status.",
  ],
  DEPLOYMENT_REVISION_DRIFT: [
    "Deployment revision changed mid-run",
    "The target deployment revision changed while probes were executing.",
    "Wait for deployment stabilization and start a new explicit run.",
  ],
  UNEXPECTED_RESPONSE: [
    "Rate limit or unexpected response prevented verification",
    "The target returned an unexpected status such as 429 or a non-matching denial code.",
    "Check staging rate limits and denial payload structure before verifying again.",
  ],
  EXECUTION_TIMEOUT: [
    "Verification timed out",
    "Probes or final context validation exceeded the execution deadline.",
    "Check target latency and fixture availability, then start a new explicit run.",
  ],
  LEASE_EXPIRED: [
    "Runner lease expired",
    "The assigned worker did not complete within its lease window.",
    "Check runner health and start a new explicit run.",
  ],
  QUEUE_EXPIRED: [
    "Queue timeout expired",
    "No eligible runner claimed this run before the queue deadline.",
    "Verify runner availability and target concurrency slots, then retry.",
  ],
  TARGET_BLOCKED: [
    "Target blocked or revoked",
    "The approved target is inactive, revoked, or expired.",
    "Ask a project administrator to approve an active target version.",
  ],
};

export function describeOutcome(outcome, reason) {
  if (reason && REASON_COPY[reason]) return REASON_COPY[reason];
  const fallback = {
    PASS: REASON_COPY.EXPECTED_DENIAL_OBSERVED,
    FAIL: REASON_COPY.DENIAL_STATUS_VIOLATION,
    INCONCLUSIVE: REASON_COPY.UNEXPECTED_RESPONSE,
    ERROR: REASON_COPY.EXECUTION_TIMEOUT,
    QUEUED: [
      "Verification queued",
      "Waiting for an eligible execution runner and target slot.",
      "Polling status automatically.",
    ],
    RUNNING: [
      "Verification running",
      "Runner is executing the five-probe verification sequence.",
      "Polling status automatically until terminal completion.",
    ],
  };
  return (
    fallback[outcome] || [
      outcome || "Pending",
      reason || "Verification status recorded.",
      "",
    ]
  );
}
