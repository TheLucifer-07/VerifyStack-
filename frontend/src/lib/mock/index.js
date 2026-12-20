const now = Date.now();
const control = (value) => ({ status: 200, pointer: "/id", value });
const rules = ["invoices", "orders", "reports", "receipts"].map((path, i) => ({
  schema_version: 2,
  kind: "tenant_isolation_get",
  rule_key: "TI-00" + (i + 1),
  owner_actor: "TENANT_B",
  challenger_actor: "TENANT_A",
  owner_path: "/api/" + path + "/b_001",
  challenger_path: "/api/" + path + "/a_001",
  owner_control: control("b_001"),
  challenger_control: control("a_001"),
  denial: {
    status: 403,
    code_pointer: "/code",
    code_value: "TENANT_ACCESS_DENIED",
  },
  protected_markers: ["synthetic-b-canary-001"],
  context_contract: "fixture_identity_v1",
}));
function sorted(value) {
  return Array.isArray(value)
    ? value.map(sorted)
    : value && typeof value === "object"
      ? Object.fromEntries(
          Object.keys(value)
            .sort()
            .map((k) => [k, sorted(value[k])]),
        )
      : value;
}
async function hash(rule) {
  const bytes = new TextEncoder().encode(JSON.stringify(sorted(rule)));
  return Array.from(
    new Uint8Array(await crypto.subtle.digest("SHA-256", bytes)),
    (n) => n.toString(16).padStart(2, "0"),
  ).join("");
}
const releases = ["2026.12.3", "2026.12.2", "2026.12.1"];
const time = (ms) => new Date(now - ms).toISOString();
// Presentation-only labels and joins, never serialized as API responses.
const runners = [
  ["runner-01", "Healthy", time(12000)],
  ["runner-02", "Idle", time(90000)],
  ["runner-03", "Offline", time(5400000)],
];
export async function samples() {
  const hashes = await Promise.all(rules.map(hash));
  const runs = Array.from({ length: 13 }, (_, i) => {
    const k = i % 4,
      outcome = { 0: "FAIL", 2: "INCONCLUSIVE", 4: "ERROR" }[i] || "PASS";
    const reason = {
      FAIL: "DENIAL_STATUS_VIOLATION",
      PASS: "EXPECTED_DENIAL_OBSERVED",
      INCONCLUSIVE: "UNEXPECTED_RESPONSE",
      ERROR: "EXECUTION_TIMEOUT",
    }[outcome];
    const ms = (2 + i * i * 2) * 60000;
    const observations = [1, 2, 3, 4, 5].map((ordinal) =>
      ordinal === 3
        ? {
            ordinal,
            status: { FAIL: 200, INCONCLUSIVE: 429 }[outcome] || 403,
            denial_match: !["FAIL", "INCONCLUSIVE"].includes(outcome),
            protected_marker_seen: false,
            complete: true,
          }
        : { ordinal, status: 200, control_ok: true, complete: true },
    );
    return {
      run_id: "r_" + (0x7f3a91 - i * 731).toString(16),
      rule_key: rules[k].rule_key,
      rule_sha256: hashes[k],
      release: releases[Math.floor(Math.min(i, 11) / 4)],
      source: i === 5 ? "local" : "hosted",
      runner: i === 5 ? "—" : runners[i % 2][0],
      started_at: time(ms + 3200 + i * 300),
      completed_at: time(ms),
      outcome,
      reason,
      observations,
    };
  });
  return { rules, runs, runners, releases };
}
