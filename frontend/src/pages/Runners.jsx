import { Card } from "../components/ui/Card";
import { Skeleton } from "../components/ui/Skeleton";
import { ErrorState } from "../components/ui/ErrorState";
import { EmptyState } from "../components/ui/EmptyState";
import { PageHeader } from "../components/layout/PageHeader";
import { RunnerStatusDot } from "../components/domain/RunnerStatusDot";
import { ago } from "../lib/format";
import { mock } from "../lib/api";
import { useAuth } from "../lib/auth";
import { useLiveAsync } from "../lib/hooks/useLiveAsync";
import { listProjectRunners } from "../lib/liveApi";
import { Server } from "lucide-react";

export function Fleet({ rows, full }) {
  if (!rows?.length) {
    return <p>No runners registered for this project.</p>;
  }
  return rows.map((entry) => {
    const [id, state, t, lease] = Array.isArray(entry)
      ? [entry[0], entry[1], entry[2], "None"]
      : [
          entry.runner_id,
          entry.state,
          entry.last_heartbeat_at,
          entry.lease || "None",
        ];
    return (
      <div key={id} className="row fleet">
        <Server size={18} />
        <div>
          <b>{id}</b>
          <div title={t}>{t ? ago(t) : "No heartbeat yet"}</div>
        </div>
        <span className="push">
          <RunnerStatusDot state={state} />
        </span>
        {full && <span>Current lease · {lease}</span>}
      </div>
    );
  });
}

function LiveRunners({ token, projectId }) {
  const { data, loading, error, reload } = useLiveAsync(
    (signal) => listProjectRunners(token, projectId, signal),
    [projectId],
    Boolean(token && projectId),
  );

  if (loading && !data) return <Skeleton />;
  if (error) return <ErrorState error={error} reload={reload} />;

  return (
    <>
      <PageHeader
        title="Runners"
        subtitle="Execution workers · last heartbeat and lease"
      />
      <Card>
        {data?.length ? (
          <Fleet rows={data} full />
        ) : (
          <EmptyState action={<button onClick={reload}>Refresh</button>}>
            No runners registered for this project.
          </EmptyState>
        )}
      </Card>
    </>
  );
}

export default function Runners({ runners }) {
  const auth = useAuth();
  if (!mock) {
    return (
      <LiveRunners token={auth.token} projectId={auth.activeProjectId} />
    );
  }
  return (
    <>
      <PageHeader
        title="Runners"
        subtitle="Execution workers · last heartbeat and lease"
      />
      <Card>
        <Fleet rows={runners} full />
      </Card>
    </>
  );
}
