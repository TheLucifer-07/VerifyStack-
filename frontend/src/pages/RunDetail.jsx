import { Card } from "../components/ui/Card";
import { EmptyState } from "../components/ui/EmptyState";
import { PageHeader } from "../components/layout/PageHeader";
import { VerdictBadge } from "../components/domain/VerdictBadge";
import { ProbeTimeline } from "../components/domain/ProbeTimeline";
import { HashChip } from "../components/domain/HashChip";
import { JsonViewer } from "../components/domain/JsonViewer";
import { ProvenanceBadge } from "../components/domain/ProvenanceBadge";
import { ReasonCodeChip } from "../components/domain/ReasonCodeChip";
import { useParams } from "react-router-dom";
import { allowed, duration } from "../lib/format";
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
export default function RunDetail({ runs, rules }) {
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
