import { Card } from "../components/ui/Card";
import { DataTable } from "../components/ui/DataTable";
import { Skeleton } from "../components/ui/Skeleton";
import { ErrorState } from "../components/ui/ErrorState";
import { EmptyState } from "../components/ui/EmptyState";
import { PageHeader } from "../components/layout/PageHeader";
import { ReleaseGateCard } from "../components/domain/ReleaseGateCard";
import { VerdictBadge } from "../components/domain/VerdictBadge";
import { HashChip } from "../components/domain/HashChip";
import { useState } from "react";
import { Link } from "react-router-dom";
import { gate, ago } from "../lib/format";
import { mock } from "../lib/api";
import { useAuth } from "../lib/auth";
import { useLiveAsync } from "../lib/hooks/useLiveAsync";
import {
  getReleaseGuarantees,
  listProjectDeployments,
} from "../lib/liveApi";
import { RunTable } from "./Runs";

function MockReleases({ runs, releases, rules }) {
  const [selected, set] = useState(releases[0]);
  const rows = (id) =>
    runs.filter((r) => r.release === id && r.source === "hosted");
  return (
    <>
      <PageHeader
        title="Releases"
        subtitle="Required hosted checks by deployment"
      />
      <div className="grid">
        <div className="grid three">
          {releases.map((id) => (
            <div key={id}>
              <button
                title={rows(id)[0]?.completed_at}
                aria-pressed={id === selected}
                onClick={() => set(id)}
              >
                {id} · {ago(rows(id)[0]?.completed_at)}
              </button>
              <ReleaseGateCard {...gate(rows(id), rules)} />
            </div>
          ))}
        </div>
        <Card>
          <h2>Deciding runs · {selected}</h2>
          <RunTable
            rows={rules
              .map((x) => rows(selected).find((r) => r.rule_key === x.rule_key))
              .filter(Boolean)}
          />
        </Card>
      </div>
    </>
  );
}

function LiveReleases({ token, projectId }) {
  const [selectedId, setSelectedId] = useState("");

  const { data, loading, error, reload } = useLiveAsync(
    async (signal) => {
      const deployments = await listProjectDeployments(token, projectId, signal);
      const top = deployments.slice(0, 6);
      const guarantees = await Promise.all(
        top.map((d) =>
          getReleaseGuarantees(token, projectId, d.deployment_id, signal),
        ),
      );
      return top.map((dep, idx) => ({
        deployment: dep,
        gate: guarantees[idx],
      }));
    },
    [projectId],
    Boolean(token && projectId),
  );

  if (loading && !data) return <Skeleton />;
  if (error) return <ErrorState error={error} reload={reload} />;
  if (!data?.length) {
    return (
      <>
        <PageHeader
          title="Releases"
          subtitle="Required hosted checks by deployment"
        />
        <EmptyState action={<button onClick={reload}>Refresh</button>}>
          No deployments registered for this project yet.
        </EmptyState>
      </>
    );
  }

  const active =
    data.find((entry) => entry.deployment.deployment_id === selectedId) ||
    data[0];

  const rules = active.gate.rules || [];
  const blockers = active.gate.blocking_reasons || [];

  return (
    <>
      <PageHeader
        title="Releases"
        subtitle="Mandatory guarantee coverage and promotion gate by deployment"
      />
      <div className="grid">
        <div className="grid three">
          {data.map(({ deployment, gate: depGate }) => (
            <div key={deployment.deployment_id}>
              <button
                title={deployment.created_at}
                aria-pressed={
                  deployment.deployment_id === active.deployment.deployment_id
                }
                onClick={() => setSelectedId(deployment.deployment_id)}
              >
                {deployment.revision} · {ago(deployment.created_at)}
              </button>
              <ReleaseGateCard
                status={depGate.status}
                counts={depGate.counts}
                explanation={depGate.explanation}
              />
            </div>
          ))}
        </div>
        <Card>
          <div className="row">
            <h2>Mandatory guarantees · {active.deployment.revision}</h2>
            {active.deployment.artifact_digest && (
              <span className="push">
                <HashChip hash={active.deployment.artifact_digest} />
              </span>
            )}
          </div>
          {blockers.length > 0 && (
            <div className="blockers" role="status">
              {blockers.map((reason, idx) => (
                <b key={idx}>{reason}</b>
              ))}
            </div>
          )}
          {rules.length ? (
            <DataTable
              rows={rules}
              columns={[
                ["Rule", (r) => r.rule_key || r.rule_version_id || "—"],
                [
                  "State",
                  (r) => r.outcome || r.state || r.status || "NOT_TESTED",
                  (r) => (
                    <VerdictBadge
                      verdict={r.outcome || r.state || r.status || "INCONCLUSIVE"}
                    />
                  ),
                ],
                [
                  "Gate note",
                  (r) =>
                    r.blocking_reason ||
                    r.blocker ||
                    r.reason ||
                    (r.fresh === false ? "Stale evidence" : "Satisfied"),
                ],
                [
                  "Run",
                  (r) => r.run_id || "—",
                  (r) =>
                    r.run_id ? (
                      <Link to={"/runs/" + r.run_id}>
                        {r.run_id.slice(0, 8)}…
                      </Link>
                    ) : (
                      "None"
                    ),
                ],
              ]}
            />
          ) : (
            <EmptyState action={<button onClick={reload}>Refresh</button>}>
              No mandatory rules are bound to this deployment (release remains Blocked).
            </EmptyState>
          )}
        </Card>
      </div>
    </>
  );
}

export default function Releases(props) {
  const auth = useAuth();
  if (mock) return <MockReleases {...props} />;
  return <LiveReleases token={auth.token} projectId={auth.activeProjectId} />;
}
