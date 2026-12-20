export const verdicts = ["PASS", "FAIL", "INCONCLUSIVE", "ERROR"];
export const short = (h) => h.slice(0, 8) + "…" + h.slice(-8);
export function ago(t) {
  const m = Math.floor((Date.now() - Date.parse(t)) / 60000);
  return m < 1
    ? "Just now"
    : m < 60
      ? m + " min ago"
      : m < 1440
        ? Math.floor(m / 60) + "h ago"
        : Math.floor(m / 1440) + "d ago";
}
export const duration = (r) =>
  ((Date.parse(r.completed_at) - Date.parse(r.started_at)) / 1000).toFixed(1) +
  "s";
export const allowed = (r) => r.source === "hosted" && r.outcome === "PASS";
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
