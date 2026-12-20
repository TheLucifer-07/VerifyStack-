import Magnet from "../components/ui/Magnet";
import { useMotionDisabled } from "../components/ui/Motion";
import { Button } from "../components/ui/Button";
import { Card } from "../components/ui/Card";
import { DataTable } from "../components/ui/DataTable";
import { FilterChips } from "../components/ui/FilterChips";
import { EmptyState } from "../components/ui/EmptyState";
import { ErrorState } from "../components/ui/ErrorState";
import { Skeleton } from "../components/ui/Skeleton";
import { Modal } from "../components/ui/Modal";
import { PageHeader } from "../components/layout/PageHeader";
import { VerdictBadge } from "../components/domain/VerdictBadge";
import { ProvenanceBadge } from "../components/domain/ProvenanceBadge";
import { ReasonCodeChip } from "../components/domain/ReasonCodeChip";
import { useSearchParams, Link } from "react-router-dom";
import { useEffect, useRef, useState } from "react";
import { Play } from "lucide-react";
import { duration, ago, verdicts, describeOutcome } from "../lib/format";
import { mock } from "../lib/api";
import { useAuth } from "../lib/auth";
import { useLiveAsync } from "../lib/hooks/useLiveAsync";
import {
  createProjectRun,
  listProjectActors,
  listProjectCedarPolicies,
  listProjectDeployments,
  listProjectRules,
  listProjectRuns,
  listProjectTargets,
  pollRunUntilTerminal,
  TERMINAL_STATES,
} from "../lib/liveApi";

function LiveRunModal({ close, onRunCompleted }) {
  const { token, activeProjectId, activeOrgId } = useAuth();
  const [options, setOptions] = useState(null);
  const [loadError, setLoadError] = useState(null);
  const [loadingOpts, setLoadingOpts] = useState(true);

  const [ruleVersionId, setRuleVersionId] = useState("");
  const [deploymentId, setDeploymentId] = useState("");
  const [targetVersionId, setTargetVersionId] = useState("");
  const [ownerActorId, setOwnerActorId] = useState("");
  const [challengerActorId, setChallengerActorId] = useState("");
  const [cedarPolicyId, setCedarPolicyId] = useState("");

  const [submitting, setSubmitting] = useState(false);
  const [submitError, setSubmitError] = useState("");
  const [liveDetail, setLiveDetail] = useState(null);
  const pollAbortRef = useRef(null);

  useEffect(() => {
    const controller = new AbortController();
    setLoadingOpts(true);
    setLoadError(null);

    Promise.all([
      listProjectRules(token, activeProjectId, controller.signal),
      listProjectDeployments(token, activeProjectId, controller.signal),
      listProjectTargets(token, activeProjectId, controller.signal),
      listProjectActors(token, activeProjectId, controller.signal),
      listProjectCedarPolicies(token, activeProjectId, controller.signal).catch(
        (err) => {
          if (err?.name === "AbortError") throw err;
          return [];
        },
      ),
    ]).then(
      ([rules, deployments, targets, actors, cedarPolicies]) => {
        if (controller.signal.aborted) return;
        const approvedRules = rules.filter((r) => r.approved !== false);
        const approvedTargets = targets.filter((t) => t.approved !== false);
        const usableRules = approvedRules.length ? approvedRules : rules;
        const usableTargets = approvedTargets.length ? approvedTargets : targets;

        setOptions({
          rules: usableRules,
          deployments,
          targets: usableTargets,
          actors,
          cedarPolicies,
        });
        const firstRule = usableRules[0];
        const matchActor = (alias, fallback) =>
          actors.find((a) => a.alias === alias)?.actor_version_id || fallback || "";
        setRuleVersionId(firstRule?.rule_version_id || "");
        setDeploymentId(deployments[0]?.deployment_id || "");
        setTargetVersionId(
          deployments[0]?.target_version_id ||
            usableTargets[0]?.target_version_id ||
            "",
        );
        setOwnerActorId(
          matchActor(firstRule?.owner_actor, actors[0]?.actor_version_id),
        );
        setChallengerActorId(
          matchActor(
            firstRule?.challenger_actor,
            actors[1]?.actor_version_id || actors[0]?.actor_version_id,
          ),
        );
        setCedarPolicyId(cedarPolicies[0]?.cedar_policy_id || "");
        setLoadingOpts(false);
      },
      (err) => {
        if (!controller.signal.aborted && err?.name !== "AbortError") {
          setLoadError(err);
          setLoadingOpts(false);
        }
      },
    );

    return () => {
      controller.abort();
      pollAbortRef.current?.abort();
    };
  }, [token, activeProjectId]);

  function handleClose() {
    pollAbortRef.current?.abort();
    close();
  }

  async function handleSubmit(e) {
    e.preventDefault();
    setSubmitError("");

    if (!ruleVersionId || !deploymentId || !targetVersionId) {
      setSubmitError("Select a rule version, deployment, and target.");
      return;
    }
    if (!ownerActorId || !challengerActorId) {
      setSubmitError("Select both an owner actor and a challenger actor.");
      return;
    }
    if (ownerActorId === challengerActorId) {
      setSubmitError(
        "Owner and challenger actors must be distinct actor versions.",
      );
      return;
    }

    pollAbortRef.current?.abort();
    const pollController = new AbortController();
    pollAbortRef.current = pollController;
    setSubmitting(true);

    try {
      const created = await createProjectRun(
        token,
        activeProjectId,
        {
          org_id: activeOrgId,
          rule_version_id: ruleVersionId,
          target_version_id: targetVersionId,
          owner_actor_version_id: ownerActorId,
          challenger_actor_version_id: challengerActorId,
          deployment_id: deploymentId,
          cedar_policy_id: cedarPolicyId || undefined,
        },
        pollController.signal,
      );

      setLiveDetail({ run: created, result: null, observations: [] });

      if (TERMINAL_STATES.has(created.state)) {
        setSubmitting(false);
        onRunCompleted?.();
        return;
      }

      const terminal = await pollRunUntilTerminal(
        token,
        created.run_id,
        {
          signal: pollController.signal,
          timeoutMs: 180000,
          onUpdate: (detail) => {
            if (!pollController.signal.aborted) setLiveDetail(detail);
          },
        },
      );
      if (!pollController.signal.aborted) {
        setLiveDetail(terminal);
        setSubmitting(false);
        onRunCompleted?.();
      }
    } catch (err) {
      if (!pollController.signal.aborted && err?.name !== "AbortError") {
        setSubmitError(err?.message || "Failed to execute verification run.");
        setSubmitting(false);
      }
    }
  }

  const runState = liveDetail?.run?.state;
  const terminal = TERMINAL_STATES.has(runState);
  const [title, desc] = liveDetail
    ? describeOutcome(
        runState,
        liveDetail.result?.reason || liveDetail.run?.terminal_reason,
      )
    : ["", ""];

  return (
    <Modal title="Run verification" close={handleClose}>
      {loadingOpts ? (
        <p role="status">Loading approved rules, targets, actors, and deployments…</p>
      ) : loadError ? (
        <div className="grid" role="alert">
          <p>{loadError.message}</p>
          <Button type="button" onClick={handleClose}>
            Dismiss
          </Button>
        </div>
      ) : liveDetail ? (
        <div className="grid">
          <div className="row">
            <strong>Run {liveDetail.run.run_id.slice(0, 8)}…</strong>
            <span className="push">
              <VerdictBadge verdict={runState} />
            </span>
          </div>
          <p>
            <strong>{title}</strong>
            <br />
            {desc}
          </p>
          {(liveDetail.result?.reason || liveDetail.run.terminal_reason) && (
            <div>
              <ReasonCodeChip>
                {liveDetail.result?.reason || liveDetail.run.terminal_reason}
              </ReasonCodeChip>
            </div>
          )}
          {submitError && <div role="alert">{submitError}</div>}
          <div className="row">
            <Link to={"/runs/" + liveDetail.run.run_id} onClick={handleClose}>
              Inspect run detail →
            </Link>
            {terminal && (
              <Button type="button" className="push" onClick={handleClose}>
                Done
              </Button>
            )}
          </div>
        </div>
      ) : (
        <form className="grid" onSubmit={handleSubmit}>
          <div>
            <label htmlFor="run-rule">Approved rule version</label>
            <select
              id="run-rule"
              value={ruleVersionId}
              onChange={(e) => setRuleVersionId(e.target.value)}
              required
            >
              {options.rules.map((r) => (
                <option key={r.rule_version_id || r.rule_key} value={r.rule_version_id}>
                  {r.rule_key} · v{r.version}
                  {r.approved === false ? " (Unapproved)" : ""}
                </option>
              ))}
            </select>
          </div>
          <div>
            <label htmlFor="run-deployment">Deployment</label>
            <select
              id="run-deployment"
              value={deploymentId}
              onChange={(e) => {
                const dep = options.deployments.find(
                  (d) => d.deployment_id === e.target.value,
                );
                setDeploymentId(e.target.value);
                if (dep?.target_version_id) {
                  setTargetVersionId(dep.target_version_id);
                }
              }}
              required
            >
              {options.deployments.map((d) => (
                <option key={d.deployment_id} value={d.deployment_id}>
                  {d.revision} · {d.provenance_status}
                </option>
              ))}
            </select>
          </div>
          <div>
            <label htmlFor="run-target">Target version</label>
            <select
              id="run-target"
              value={targetVersionId}
              onChange={(e) => setTargetVersionId(e.target.value)}
              required
            >
              {options.targets.map((t) => (
                <option key={t.target_version_id} value={t.target_version_id}>
                  {t.target_key} · v{t.version} ({t.profile})
                </option>
              ))}
            </select>
          </div>
          <div>
            <label htmlFor="run-owner">Owner actor</label>
            <select
              id="run-owner"
              value={ownerActorId}
              onChange={(e) => setOwnerActorId(e.target.value)}
              required
            >
              {options.actors.map((a) => (
                <option key={a.actor_version_id} value={a.actor_version_id}>
                  {a.alias} · v{a.version} ({a.expected_tenant})
                </option>
              ))}
            </select>
          </div>
          <div>
            <label htmlFor="run-challenger">Challenger actor</label>
            <select
              id="run-challenger"
              value={challengerActorId}
              onChange={(e) => setChallengerActorId(e.target.value)}
              required
            >
              {options.actors.map((a) => (
                <option key={a.actor_version_id} value={a.actor_version_id}>
                  {a.alias} · v{a.version} ({a.expected_tenant})
                </option>
              ))}
            </select>
          </div>
          {options.cedarPolicies.length > 0 && (
            <div>
              <label htmlFor="run-cedar">Cedar policy (optional)</label>
              <select
                id="run-cedar"
                value={cedarPolicyId}
                onChange={(e) => setCedarPolicyId(e.target.value)}
              >
                <option value="">None (rule contract only)</option>
                {options.cedarPolicies.map((c) => (
                  <option key={c.cedar_policy_id} value={c.cedar_policy_id}>
                    {c.policy_key} · v{c.version}
                  </option>
                ))}
              </select>
            </div>
          )}
          {submitError && <div role="alert">{submitError}</div>}
          <Button type="submit" loading={submitting}>
            <Play size={16} />
            Start verification
          </Button>
        </form>
      )}
    </Modal>
  );
}

export function Start({ onRunCompleted } = {}) {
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
      {open &&
        (mock ? (
          <Modal title="Run verification" close={() => set(false)}>
            <p>
              Sample workspace only. Starting a hosted run requires an
              authorized project and a connected API.
            </p>
            <Link to="/runs">Browse sample runs →</Link>
          </Modal>
        ) : (
          <LiveRunModal
            close={() => set(false)}
            onRunCompleted={onRunCompleted}
          />
        ))}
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
      (r) =>
        r.completed_at && r.started_at
          ? Date.parse(r.completed_at) - Date.parse(r.started_at)
          : -1,
      duration,
    ],
    [
      "When",
      (r) => r.completed_at || r.started_at || r.created_at || "",
      (r) => {
        const ts = r.completed_at || r.started_at || r.created_at;
        return <time title={ts}>{ago(ts)}</time>;
      },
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

function MockRuns({ runs }) {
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

function LiveRunsPage({ token, projectId }) {
  const [params, set] = useSearchParams();
  const q = params.get("q") || "";
  const v = params.get("v") || "All";
  const cursor = params.get("cursor") || "";

  const { data, loading, error, reload } = useLiveAsync(
    async (signal) => {
      const [runsPage, rules, deployments] = await Promise.all([
        listProjectRuns(
          token,
          projectId,
          { cursor, limit: 25, state: v === "All" ? undefined : v },
          signal,
        ),
        listProjectRules(token, projectId, signal).catch(() => []),
        listProjectDeployments(token, projectId, signal).catch(() => []),
      ]);
      const ruleByVer = new Map(rules.map((r) => [r.rule_version_id, r]));
      const depById = new Map(deployments.map((d) => [d.deployment_id, d]));
      return {
        ...runsPage,
        items: runsPage.items.map((r) => {
          const rule = ruleByVer.get(r.rule_version_id);
          const dep = depById.get(r.deployment_id);
          return {
            ...r,
            rule_key: rule?.rule_key || r.rule_key,
            rule_title: rule?.title || r.rule_title,
            rule_sha256: rule?.sha256 || r.rule_sha256,
            release: dep?.revision || r.release,
          };
        }),
      };
    },
    [projectId, cursor, v],
    Boolean(token && projectId),
  );

  if (loading && !data) return <Skeleton />;
  if (error) return <ErrorState error={error} reload={reload} />;

  const items = data?.items || [];
  const rows = items.filter((r) =>
    [r.run_id, r.rule_key, r.release, r.source, r.reason, r.outcome, r.runner]
      .join(" ")
      .toLowerCase()
      .includes(q.trim().toLowerCase()),
  );

  function updateParams(next) {
    const clean = {};
    if (next.q) clean.q = next.q;
    if (next.v && next.v !== "All") clean.v = next.v;
    if (next.cursor) clean.cursor = next.cursor;
    set(clean, { replace: Boolean(next.replace) });
  }

  return (
    <>
      <PageHeader title="Runs" subtitle="Every verification run, newest first">
        <Start onRunCompleted={reload} />
      </PageHeader>
      <Card>
        <div className="row">
          <FilterChips
            items={["All", ...verdicts, "QUEUED", "RUNNING"]}
            value={v}
            onChange={(nextV) => updateParams({ q, v: nextV })}
          />
          <input
            className="push"
            aria-label="Filter runs"
            placeholder="Search runs…"
            value={q}
            onChange={(e) =>
              updateParams({ q: e.target.value, v, cursor, replace: true })
            }
          />
        </div>
        {rows.length ? (
          <>
            <RunTable key={q + v + cursor} rows={rows} />
            {(cursor || data?.next_cursor) && (
              <div className="row">
                {cursor && (
                  <button
                    type="button"
                    onClick={() => updateParams({ q, v, cursor: "" })}
                  >
                    First page
                  </button>
                )}
                {data?.next_cursor && (
                  <button
                    type="button"
                    className="push"
                    onClick={() =>
                      updateParams({ q, v, cursor: data.next_cursor })
                    }
                  >
                    Next page →
                  </button>
                )}
              </div>
            )}
          </>
        ) : (
          <EmptyState
            action={
              <button onClick={() => set({})}>
                {q || v !== "All" || cursor ? "Clear filters" : "Refresh"}
              </button>
            }
          >
            {q || v !== "All"
              ? "No matching runs."
              : "No verification runs recorded for this project yet."}
          </EmptyState>
        )}
      </Card>
    </>
  );
}

export default function Runs(props) {
  const auth = useAuth();
  if (mock) return <MockRuns {...props} />;
  return (
    <LiveRunsPage token={auth.token} projectId={auth.activeProjectId} />
  );
}
