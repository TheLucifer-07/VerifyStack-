import { Card } from "../components/ui/Card";
import { EmptyState } from "../components/ui/EmptyState";
import { ErrorState } from "../components/ui/ErrorState";
import { Skeleton } from "../components/ui/Skeleton";
import { PageHeader } from "../components/layout/PageHeader";
import { VerdictBadge } from "../components/domain/VerdictBadge";
import { ProbeTimeline } from "../components/domain/ProbeTimeline";
import { HashChip } from "../components/domain/HashChip";
import { JsonViewer } from "../components/domain/JsonViewer";
import { ProvenanceBadge } from "../components/domain/ProvenanceBadge";
import { ReasonCodeChip } from "../components/domain/ReasonCodeChip";
import { Link, useParams } from "react-router-dom";
import { useEffect, useState } from "react";
import {
  allowed,
  describeOutcome,
  duration,
} from "../lib/format";
import { mock } from "../lib/api";
import { useAuth } from "../lib/auth";
import { useLiveAsync } from "../lib/hooks/useLiveAsync";
import {
  getRunDetail,
  pollRunUntilTerminal,
  TERMINAL_STATES,
} from "../lib/liveApi";

const copy = {
  FAIL: [
    "Cross-tenant request returned 200",
    "Tenant A received a success status for Tenant B’s resource instead of a 403 denial. No protected marker was observed. Check the ownership check on this route.",
  ],
  PASS: [
    "Expected denial observed",
    "Both actors could read their own resources. The cross-tenant request returned the expected structured denial.",
  ],
  INCONCLUSIVE: [
    "Rate limit prevented verification",
    "The cross-tenant request returned 429. Check staging rate limits before verifying again.",
  ],
  ERROR: [
    "Verification timed out",
    "All five HTTP probes finished, but final context validation exceeded the deadline. Check fixture availability before retrying.",
  ],
};

function MockRunDetail({ runs, rules }) {
  const { id } = useParams(),
    r = runs.find((x) => x.run_id === id);
  if (!r) return <EmptyState>Run unavailable.</EmptyState>;
  const [title, detail] = copy[r.outcome],
    ok = allowed(r);
  return (
    <>
      <PageHeader
        title={"Run " + id}
        subtitle={
          r.rule_key +
          " · " +
          rules.find((x) => x.rule_key === r.rule_key).kind +
          " · release " +
          r.release
        }
      >
        <VerdictBadge size="large" verdict={r.outcome} />
      </PageHeader>
      <div className="grid">
        <Card className={"hero " + r.outcome}>
          <h2>{title}</h2>
          <div>{detail}</div>
          <div>
            <ReasonCodeChip>{r.reason}</ReasonCodeChip>
          </div>
          <b>
            {r.source === "local"
              ? "Local results cannot authorize promotion."
              : ok
                ? "This rule passed. All required rules must pass to promote."
                : "This run blocks promotion."}
          </b>
        </Card>
        <div className="row">
          <h2>Five probes</h2>
          <span className="push">{duration(r)} · HTTP GET</span>
        </div>
        <ProbeTimeline probes={r.observations} />
        <div className="grid three">
          <Card>
            <small>Rule hash · SHA-256</small>
            <div>
              <HashChip hash={r.rule_sha256} />
            </div>
          </Card>
          <Card>
            <small>Source</small>
            <p>
              {r.source === "hosted" ? (
                "Hosted ·"
              ) : (
                <ProvenanceBadge source={r.source} />
              )}{" "}
              {r.runner}
            </p>
          </Card>
          <Card>
            <small>Gate effect</small>
            <h3 style={{ color: ok ? "var(--pass)" : "var(--fail)" }}>
              {ok ? "Allows promotion" : "Blocks promotion"}
            </h3>
          </Card>
        </div>
        <Card>
          <JsonViewer collapse="Raw observations" value={r.observations} />
        </Card>
        <p>
          Scope is limited to these synthetic actors, fixtures, rule and
          deployment.
        </p>
      </div>
    </>
  );
}

function extractCedarDecisions(cedar) {
  if (!cedar || typeof cedar !== "object") return [];
  if (Array.isArray(cedar.decisions)) {
    return cedar.decisions.map((d, i) => [
      d.label || d.probe || d.actor || `Probe ${i + 1}`,
      String(d.decision || d.effect || d.expected || "ALLOW").toUpperCase(),
    ]);
  }
  if (Array.isArray(cedar.evaluations)) {
    return cedar.evaluations.map((d, i) => [
      d.label || d.probe || d.action || `Probe ${i + 1}`,
      String(d.decision || d.effect || "ALLOW").toUpperCase(),
    ]);
  }
  if (cedar.expected_decisions && typeof cedar.expected_decisions === "object") {
    return Object.entries(cedar.expected_decisions).map(([k, v]) => [
      k.replace(/_/g, " "),
      String(v).toUpperCase(),
    ]);
  }
  const explicit = [
    ["Owner control", cedar.owner_decision || cedar.owner_expected],
    ["Challenger control", cedar.challenger_decision || cedar.challenger_expected],
    ["Cross-tenant read", cedar.cross_tenant_decision || cedar.cross_tenant_expected],
  ].filter(([, val]) => Boolean(val));
  if (explicit.length) {
    return explicit.map(([k, v]) => [k, String(v).toUpperCase()]);
  }
  if (cedar.decision || cedar.expected_decision) {
    return [
      [
        "Policy decision",
        String(cedar.decision || cedar.expected_decision).toUpperCase(),
      ],
    ];
  }
  return [];
}

function LiveRunDetail({ token }) {
  const { id } = useParams();
  const [polled, setPolled] = useState(null);
  const [pollError, setPollError] = useState("");

  const { data, loading, error, reload } = useLiveAsync(
    (signal) => getRunDetail(token, id, signal),
    [id],
    Boolean(token && id),
  );

  const detail = polled?.run?.run_id === id ? polled : data;
  const runState = detail?.run?.state;

  useEffect(() => {
    setPolled(null);
    setPollError("");
  }, [id]);

  useEffect(() => {
    if (!token || !id || !runState || TERMINAL_STATES.has(runState)) {
      return undefined;
    }
    const controller = new AbortController();
    pollRunUntilTerminal(token, id, {
      signal: controller.signal,
      timeoutMs: 180000,
      onUpdate: (next) => {
        if (!controller.signal.aborted) setPolled(next);
      },
    }).catch((err) => {
      if (!controller.signal.aborted && err?.name !== "AbortError") {
        setPollError(err?.message || "Run polling stopped.");
      }
    });
    return () => controller.abort();
  }, [token, id, runState]);

  if (loading && !detail) return <Skeleton />;
  if (error) return <ErrorState error={error} reload={reload} />;
  if (!detail) return <EmptyState>Run unavailable.</EmptyState>;

  const { run, result, observations, cedar } = detail;
  const outcome = result?.outcome || run.state;
  const reason = result?.reason || run.terminal_reason || run.state;
  const [title, explanation, remediation] = describeOutcome(outcome, reason);
  const terminal = TERMINAL_STATES.has(run.state);
  const ok = terminal && outcome === "PASS" && run.source !== "local";
  const ruleHash =
    result?.evidence_json?.rule_sha256 || run.rule_sha256 || "";
  const evidenceHash = result?.evidence_hash || "";
  const context = result?.evidence_json?.context || null;
  const cedarDecisions = extractCedarDecisions(cedar);

  return (
    <>
      <PageHeader
        title={"Run " + id}
        subtitle={`${run.rule_key} · release ${run.release}`}
      >
        <VerdictBadge size="large" verdict={outcome} />
      </PageHeader>
      <div className="grid">
        <Card className={"hero " + outcome}>
          <h2>{title}</h2>
          <div>{explanation}</div>
          {remediation && <small>{remediation}</small>}
          <div>
            <ReasonCodeChip>{reason}</ReasonCodeChip>
          </div>
          <b>
            {!terminal
              ? `Verification ${run.state.toLowerCase()}. Polling for terminal verdict…`
              : run.source === "local"
                ? "Local results cannot authorize promotion."
                : ok
                  ? "This rule passed. All required rules must pass to promote."
                  : "This run blocks promotion."}
          </b>
          {pollError && <div role="alert">{pollError}</div>}
        </Card>

        <div className="row">
          <h2>Five probes</h2>
          <span className="push">{duration(run)} · HTTP GET</span>
        </div>
        {observations.length ? (
          <ProbeTimeline probes={observations} />
        ) : (
          <Card>
            <p>
              {terminal
                ? "No probe observations were recorded before this run reached its terminal state."
                : "Probes have not reported yet. Waiting for runner observations…"}
            </p>
          </Card>
        )}

        <div className="grid three">
          <Card>
            <small>Rule &amp; Evidence SHA-256</small>
            <div className="grid">
              <div>{ruleHash ? <HashChip hash={ruleHash} /> : "—"}</div>
              {evidenceHash && (
                <div>
                  <small>Evidence </small>
                  <HashChip hash={evidenceHash} />
                </div>
              )}
            </div>
          </Card>
          <Card>
            <small>Source</small>
            <p>
              {run.source === "hosted" ? (
                "Hosted ·"
              ) : (
                <ProvenanceBadge source={run.source} />
              )}{" "}
              {run.runner}
            </p>
          </Card>
          <Card>
            <small>Gate effect</small>
            <h3
              style={{
                color: !terminal
                  ? "var(--text-strong)"
                  : ok
                    ? "var(--pass)"
                    : "var(--fail)",
              }}
            >
              {!terminal
                ? "Pending completion"
                : ok
                  ? "Allows promotion"
                  : "Blocks promotion"}
            </h3>
          </Card>
        </div>

        {(cedar || run.cedar_policy_id) && (
          <Card>
            <div className="row">
              <h2>Cedar policy evaluation</h2>
              {cedar?.policy_key && (
                <span className="pill">
                  {cedar.policy_key} · v{cedar.version ?? 1}
                </span>
              )}
              {cedar?.sha256 && (
                <span className="push">
                  <HashChip hash={cedar.sha256} />
                </span>
              )}
            </div>
            {cedarDecisions.length > 0 ? (
              <div className="row">
                {cedarDecisions.map(([label, decision]) => (
                  <span
                    key={label}
                    className={
                      "pill " + (decision === "DENY" ? "FAIL" : "PASS")
                    }
                  >
                    {label}: {decision}
                  </span>
                ))}
              </div>
            ) : (
              <p>
                Bound Cedar policy ID:{" "}
                <code>{run.cedar_policy_id || cedar?.cedar_policy_id}</code>
              </p>
            )}
          </Card>
        )}

        {context && (
          <Card>
            <h2>Execution context checks</h2>
            <div className="row">
              {Object.entries(context).map(([k, val]) => (
                <span
                  key={k}
                  className={"pill " + (val ? "PASS" : "FAIL")}
                >
                  {k.replace(/_/g, " ")}: {String(val)}
                </span>
              ))}
            </div>
          </Card>
        )}

        <Card>
          <JsonViewer collapse="Raw observations" value={observations} />
          {result && (
            <JsonViewer
              collapse="Evidence manifest"
              value={result.evidence_json}
            />
          )}
        </Card>
        <div className="row">
          <p>
            Scope is limited to these synthetic actors, fixtures, rule and
            deployment.
          </p>
          {result && (
            <Link className="push" to="/evidence">
              Inspect in Evidence library →
            </Link>
          )}
        </div>
      </div>
    </>
  );
}

export default function RunDetail(props) {
  const auth = useAuth();
  if (mock) return <MockRunDetail {...props} />;
  return <LiveRunDetail token={auth.token} />;
}
