import { Card } from "../components/ui/Card";
import { DataTable } from "../components/ui/DataTable";
import { EmptyState } from "../components/ui/EmptyState";
import { DisabledFeature } from "../components/ui/DisabledFeature";
import { PageHeader } from "../components/layout/PageHeader";
import { VerdictBadge } from "../components/domain/VerdictBadge";
import { HashChip } from "../components/domain/HashChip";
import { JsonViewer } from "../components/domain/JsonViewer";
import { useParams } from "react-router-dom";
import { RunTable } from "./Runs";
export default function Rules({ rules, runs }) {
  const { id } = useParams(),
    rule = id ? rules.find((r) => r.rule_key === id) : rules[0];
  if (!rule) return <EmptyState>Rule unavailable.</EmptyState>;
  const history = runs.filter((r) => r.rule_key === rule.rule_key),
    latest = (x) => runs.find((r) => r.rule_key === x.rule_key)?.outcome;
  return (
    <>
      <PageHeader
        title="Rules"
        subtitle="Authorization contracts verified on every release"
      >
        <DisabledFeature>New rule</DisabledFeature>
      </PageHeader>
      <div className="grid">
        <div className="grid two">
          <Card>
            <DataTable
              rows={rules}
              href={(r) => "/rules/" + r.rule_key}
              columns={[
                ["Rule", (r) => r.rule_key],
                ["Kind", (r) => r.kind],
                [
                  "Latest verdict",
                  latest,
                  (r) =>
                    latest(r) ? (
                      <VerdictBadge verdict={latest(r)} />
                    ) : (
                      "No runs"
                    ),
                ],
              ]}
            />
          </Card>
          <Card>
            <h2>{rule.rule_key} contract</h2>
            {history.length > 0 && <HashChip hash={history[0].rule_sha256} />}
            <JsonViewer value={rule} />
          </Card>
        </div>
        {id && (
          <Card>
            <h2>Run history</h2>
            <RunTable rows={history} />
          </Card>
        )}
      </div>
    </>
  );
}
