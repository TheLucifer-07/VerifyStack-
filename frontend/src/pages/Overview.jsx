import { Card } from "../components/ui/Card";
import { Dashboard } from "../components/domain/Dashboard";
import { StatCard } from "../components/domain/StatCard";
import { ReleaseGateCard } from "../components/domain/ReleaseGateCard";
import { gate, verdicts } from "../lib/format";
import { RunTable, Start } from "./Runs";
import { Fleet } from "./Runners";
import { Link } from "react-router-dom";
export default function Overview({ runs, releases, rules, runners }) {
  const totals = verdicts.map(
    (v) => runs.filter((r) => r.outcome === v).length,
  );
  const release = releases[0],
    result = gate(
      runs.filter((r) => r.release === release),
      rules,
    );
  return (
    <>
      <Dashboard
        rules={rules}
        runs={runs}
        release={release}
        result={result}
        action={<Start />}
      />
      <div className="grid">
        <div className="grid split">
          <ReleaseGateCard
            {...result}
            checks={rules.map(({ rule_key }) => [
              rule_key,
              runs.find(
                (r) =>
                  r.rule_key === rule_key &&
                  r.release === release &&
                  r.source === "hosted",
              ),
            ])}
          />
          <Card className="activity">
            <h2>Verification activity</h2>
            <p>{runs.length} runs across all releases</p>
            <div className="segments" aria-hidden="true">
              {verdicts.map(
                (v, i) =>
                  totals[i] > 0 && (
                    <span className={v} key={v} style={{ flex: totals[i] }} />
                  ),
              )}
            </div>
            <div className="grid two stats">
              {verdicts.map((v, i) => (
                <StatCard
                  key={v}
                  verdict={v}
                  delay={i + 1}
                  label={["Passed", "Failed", "Inconclusive", "Errors"][i]}
                  value={totals[i]}
                />
              ))}
            </div>
          </Card>
        </div>
        <div className="grid wide">
          <Card delay={4}>
            <div className="row">
              <h2>Recent runs</h2>
              <Link className="push" to="/runs">
                View all →
              </Link>
            </div>
            <RunTable rows={runs.slice(0, 5)} compact />
          </Card>
          <Card delay={5}>
            <div className="row">
              <h2>Runners</h2>
              <Link className="push" to="/runners">
                View all →
              </Link>
            </div>
            <Fleet rows={runners} />
          </Card>
        </div>
      </div>
    </>
  );
}
