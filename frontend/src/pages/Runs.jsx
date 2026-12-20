import Magnet from "../components/ui/Magnet";
import { useMotionDisabled } from "../components/ui/Motion";
import { Button } from "../components/ui/Button";
import { Card } from "../components/ui/Card";
import { DataTable } from "../components/ui/DataTable";
import { FilterChips } from "../components/ui/FilterChips";
import { EmptyState } from "../components/ui/EmptyState";
import { Modal } from "../components/ui/Modal";
import { PageHeader } from "../components/layout/PageHeader";
import { VerdictBadge } from "../components/domain/VerdictBadge";
import { ProvenanceBadge } from "../components/domain/ProvenanceBadge";
import { useSearchParams, Link } from "react-router-dom";
import { useState } from "react";
import { Play } from "lucide-react";
import { duration, ago, verdicts } from "../lib/format";
export function Start() {
  const reduced = useMotionDisabled();
  const [open, set] = useState(false);
  return (
    <>
      <Magnet
        disabled={reduced || open}
        padding={16}
        maxOffset={3}
        magnetStrength={16}
        spring={{ stiffness: 260, damping: 24 }}
        wrapperClassName="runMagnet"
        innerClassName="runTarget"
      >
        <Button onClick={() => set(true)}>
          <Play size={16} />
          Run verification
        </Button>
      </Magnet>
      {open && (
        <Modal title="Run verification" close={() => set(false)}>
          <p>
            Sample workspace only. Starting a hosted run requires an authorized
            project and a connected API.
          </p>
          <Link to="/runs">Browse sample runs →</Link>
        </Modal>
      )}
    </>
  );
}
export function RunTable({ rows, compact }) {
  const cols = [
    ["Run", (r) => r.run_id],
    ["Rule", (r) => r.rule_key],
    ["Release", (r) => r.release],
    ["Verdict", (r) => r.outcome, (r) => <VerdictBadge verdict={r.outcome} />],
    [
      "Source",
      (r) => r.source,
      (r) =>
        r.source === "local" ? (
          <ProvenanceBadge source={r.source} />
        ) : (
          <span className="sr">Hosted</span>
        ),
    ],
    [
      "Duration",
      (r) => Date.parse(r.completed_at) - Date.parse(r.started_at),
      duration,
    ],
    [
      "When",
      (r) => r.completed_at,
      (r) => <time title={r.completed_at}>{ago(r.completed_at)}</time>,
    ],
  ];
  return (
    <DataTable
      columns={cols.filter(
        ([name]) =>
          !(compact && ["Release", "Duration"].includes(name)) &&
          (name !== "Source" || rows.some((r) => r.source === "local")),
      )}
      rows={rows}
      href={(r) => "/runs/" + r.run_id}
    />
  );
}
export default function Runs({ runs }) {
  const [params, set] = useSearchParams(),
    q = params.get("q") || "",
    v = params.get("v") || "All";
  const rows = runs.filter(
    (r) =>
      (v === "All" || v === r.outcome) &&
      [r.run_id, r.rule_key, r.release, r.source, r.reason, r.outcome, r.runner]
        .join(" ")
        .toLowerCase()
        .includes(q.trim().toLowerCase()),
  );
  return (
    <>
      <PageHeader title="Runs" subtitle="Every verification run, newest first">
        <Start />
      </PageHeader>
      <Card>
        <div className="row">
          <FilterChips
            items={["All", ...verdicts]}
            value={v}
            onChange={(v) => set({ q, v })}
          />
          <input
            className="push"
            aria-label="Filter runs"
            placeholder="Search runs…"
            value={q}
            onChange={(e) => set({ q: e.target.value, v }, { replace: true })}
          />
        </div>
        {rows.length ? (
          <RunTable key={q + v} rows={rows} />
        ) : (
          <EmptyState
            action={<button onClick={() => set({})}>Clear filters</button>}
          >
            No matching runs.
          </EmptyState>
        )}
      </Card>
    </>
  );
}
