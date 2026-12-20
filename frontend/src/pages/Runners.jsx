import { Card } from "../components/ui/Card";
import { PageHeader } from "../components/layout/PageHeader";
import { RunnerStatusDot } from "../components/domain/RunnerStatusDot";
import { ago } from "../lib/format";
import { Server } from "lucide-react";
export function Fleet({ rows, full }) {
  return rows.map(([id, state, t]) => (
    <div key={id} className="row fleet">
      <Server size={18} />
      <div>
        <b>{id}</b>
        <div title={t}>{ago(t)}</div>
      </div>
      <span className="push">
        <RunnerStatusDot state={state} />
      </span>
      {full && <span>Current lease · None</span>}
    </div>
  ));
}
export default function Runners({ runners }) {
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
