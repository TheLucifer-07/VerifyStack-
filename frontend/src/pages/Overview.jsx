import { Card } from "../components/ui/Card";
import { Skeleton } from "../components/ui/Skeleton";
import { ErrorState } from "../components/ui/ErrorState";
import { Dashboard } from "../components/domain/Dashboard";
import { StatCard } from "../components/domain/StatCard";
import { ReleaseGateCard } from "../components/domain/ReleaseGateCard";
import { gate, verdicts } from "../lib/format";
import { mock } from "../lib/api";
import { useAuth } from "../lib/auth";
import { useLiveAsync } from "../lib/hooks/useLiveAsync";
import {
  getProjectSummary,
  getReleaseGuarantees,
  listProjectDeployments,
  listProjectRules,
  listProjectRunners,
  listProjectRuns,
} from "../lib/liveApi";
import { RunTable, Start } from "./Runs";
import { Fleet } from "./Runners";
import { Link } from "react-router-dom";

function MockOverview({ runs, releases, rules, runners }) {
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

function LiveOverview({ token, projectId }) {
  const { data, loading, error, reload } = useLiveAsync(
    async (signal) => {
      const [summary, rules, runsPage, deployments, runners] =
        await Promise.all([
          getProjectSummary(token, projectId, signal),
          listProjectRules(token, projectId, signal),
          listProjectRuns(token, projectId, { limit: 25 }, signal),
          listProjectDeployments(token, projectId, signal),
          listProjectRunners(token, projectId, signal),
        ]);
      const latestDep = deployments[0] || null;
      const gateResult = latestDep
        ? await getReleaseGuarantees(
            token,
            projectId,
            latestDep.deployment_id,
            signal,
          )
        : {
            status: "Blocked",
            counts: [0, 0, 0, 0],
            explanation: "No deployments registered for this project yet.",
            rules: [],
          };
      const ruleByVer = new Map(rules.map((r) => [r.rule_version_id, r]));
      const depById = new Map(deployments.map((d) => [d.deployment_id, d]));
      const enrichedRuns = runsPage.items.map((r) => {
        const rule = ruleByVer.get(r.rule_version_id);
        const dep = depById.get(r.deployment_id);
        return {
          ...r,
          rule_key: rule?.rule_key || r.rule_key,
          rule_title: rule?.title || r.rule_title,
          rule_sha256: rule?.sha256 || r.rule_sha256,
          release: dep?.revision || r.release,
        };
      });
      return {
        summary,
        rules,
        runs: enrichedRuns,
        deployments,
        latestDep,
        gateResult,
        runners,
      };
    },
    [projectId],
    Boolean(token && projectId),
  );

  if (loading && !data) return <Skeleton />;
  if (error) return <ErrorState error={error} reload={reload} />;

  const { summary, rules, runs, latestDep, gateResult, runners } = data;
  const totals = [
    summary.pass_count,
    summary.fail_count,
    summary.inconclusive_count,
    summary.error_count,
  ];
  const release = latestDep?.revision || "—";
  const result = {
    counts: gateResult.counts,
    status: gateResult.status,
    explanation: gateResult.explanation,
  };
  const checks = gateResult.rules?.length
    ? gateResult.rules.map((c) => [
        c.rule_key || c.rule_version_id?.slice(0, 8) || "Rule",
        c.run_id
          ? {
              run_id: c.run_id,
              outcome: c.outcome || c.state || c.status || "INCONCLUSIVE",
              reason: c.blocking_reason || c.blocker || c.reason || "",
            }
          : null,
      ])
    : rules.map(({ rule_key }) => [
        rule_key,
        runs.find((r) => r.rule_key === rule_key && r.source === "hosted"),
      ]);

  const inFlight = summary.queued_count + summary.running_count;

  return (
    <>
      <Dashboard
        rules={rules}
        runs={runs}
        release={release}
        result={result}
        action={<Start onRunCompleted={reload} />}
      />
      <div className="grid">
        <div className="grid split">
          <ReleaseGateCard {...result} checks={checks} />
          <Card className="activity">
            <h2>Verification activity</h2>
            <p>
              {summary.total_runs} runs across all releases
              {inFlight > 0
                ? ` (${summary.queued_count} queued, ${summary.running_count} running)`
                : ""}
            </p>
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

export default function Overview(props) {
  const auth = useAuth();
  if (mock) return <MockOverview {...props} />;
  return <LiveOverview token={auth.token} projectId={auth.activeProjectId} />;
}
