import { Card } from "../components/ui/Card";
import { PageHeader } from "../components/layout/PageHeader";
import { ReleaseGateCard } from "../components/domain/ReleaseGateCard";
import { useState } from "react";
import { gate, ago } from "../lib/format";
import { RunTable } from "./Runs";
export default function Releases({ runs, releases, rules }) {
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
