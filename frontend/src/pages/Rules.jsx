import { Card } from "../components/ui/Card";
import { Button } from "../components/ui/Button";
import { DataTable } from "../components/ui/DataTable";
import { EmptyState } from "../components/ui/EmptyState";
import { ErrorState } from "../components/ui/ErrorState";
import { Skeleton } from "../components/ui/Skeleton";
import { DisabledFeature } from "../components/ui/DisabledFeature";
import { Modal } from "../components/ui/Modal";
import { PageHeader } from "../components/layout/PageHeader";
import { VerdictBadge } from "../components/domain/VerdictBadge";
import { HashChip } from "../components/domain/HashChip";
import { JsonViewer } from "../components/domain/JsonViewer";
import { useParams } from "react-router-dom";
import { useEffect, useRef, useState } from "react";
import { Plus } from "lucide-react";
import { mock } from "../lib/api";
import { useAuth } from "../lib/auth";
import { useLiveAsync } from "../lib/hooks/useLiveAsync";
import {
  createProjectRule,
  listProjectCedarPolicies,
  listProjectRules,
  listProjectRuns,
} from "../lib/liveApi";
import { RunTable } from "./Runs";

const RULE_TEMPLATE = JSON.stringify(
  {
    schema_version: 2,
    kind: "tenant_isolation_get",
    rule_key: "TI-005",
    owner_actor: "TENANT_B",
    challenger_actor: "TENANT_A",
    owner_path: "/api/invoices/b_001",
    challenger_path: "/api/invoices/a_001",
    owner_control: { status: 200, pointer: "/id", value: "b_001" },
    challenger_control: { status: 200, pointer: "/id", value: "a_001" },
    denial: {
      status: 403,
      code_pointer: "/code",
      code_value: "TENANT_ACCESS_DENIED",
    },
    protected_markers: ["synthetic-b-canary-001"],
    context_contract: "fixture_identity_v1",
  },
  null,
  2,
);

function CreateRuleModal({ close, onCreated }) {
  const { token, activeProjectId } = useAuth();
  const [title, setTitle] = useState("Tenant isolation GET rule");
  const [jsonText, setJsonText] = useState(RULE_TEMPLATE);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState("");
  const abortRef = useRef(null);

  useEffect(() => {
    return () => abortRef.current?.abort();
  }, []);

  async function handleSubmit(e) {
    e.preventDefault();
    setError("");
    let parsed;
    try {
      parsed = JSON.parse(jsonText);
    } catch {
      setError("Rule JSON is not valid JSON.");
      return;
    }
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      setError("Rule JSON must be an object.");
      return;
    }
    if (typeof parsed.rule_key !== "string" || !parsed.rule_key.trim()) {
      setError("Rule JSON must include a valid rule_key.");
      return;
    }

    abortRef.current?.abort();
    const controller = new AbortController();
    abortRef.current = controller;
    setSubmitting(true);

    try {
      await createProjectRule(
        token,
        activeProjectId,
        {
          rule_key: parsed.rule_key,
          title: title.trim() || parsed.rule_key,
          rule_json: parsed,
        },
        controller.signal,
      );
      if (!controller.signal.aborted) {
        setSubmitting(false);
        onCreated?.();
        close();
      }
    } catch (err) {
      if (!controller.signal.aborted && err?.name !== "AbortError") {
        setError(err?.message || "Failed to create rule.");
        setSubmitting(false);
      }
    }
  }

  return (
    <Modal title="New verification rule" close={close}>
      <form className="grid" onSubmit={handleSubmit}>
        <div>
          <label htmlFor="rule-title">Rule title</label>
          <input
            id="rule-title"
            value={title}
            onChange={(e) => setTitle(e.target.value)}
            required
          />
        </div>
        <div>
          <label htmlFor="rule-json">Rule contract JSON (schema v2)</label>
          <textarea
            id="rule-json"
            rows={14}
            spellCheck={false}
            value={jsonText}
            onChange={(e) => setJsonText(e.target.value)}
            style={{
              width: "100%",
              fontFamily: "var(--mono, monospace)",
              fontSize: "12px",
              padding: "10px",
              borderRadius: "10px",
              border: "1px solid var(--border)",
              background: "var(--bg)",
              color: "inherit",
            }}
            required
          />
        </div>
        {error && <div role="alert">{error}</div>}
        <Button type="submit" loading={submitting}>
          Create rule
        </Button>
      </form>
    </Modal>
  );
}

function MockRules({ rules, runs }) {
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

function LiveRules({ token, projectId }) {
  const { id } = useParams();
  const [modalOpen, setModalOpen] = useState(false);

  const { data, loading, error, reload } = useLiveAsync(
    async (signal) => {
      const [rules, runsPage, cedarPolicies] = await Promise.all([
        listProjectRules(token, projectId, signal),
        listProjectRuns(token, projectId, { limit: 25 }, signal),
        listProjectCedarPolicies(token, projectId, signal).catch((err) => {
          if (err?.name === "AbortError") throw err;
          return [];
        }),
      ]);
      return { rules, runs: runsPage.items, cedarPolicies };
    },
    [projectId],
    Boolean(token && projectId),
  );

  if (loading && !data) return <Skeleton />;
  if (error) return <ErrorState error={error} reload={reload} />;

  const { rules, runs, cedarPolicies } = data;
  const rule = id
    ? rules.find((r) => r.rule_key === id || r.rule_version_id === id)
    : rules[0];

  const latestFor = (x) =>
    runs.find(
      (r) =>
        r.rule_key === x.rule_key ||
        (x.rule_version_id && r.rule_version_id === x.rule_version_id),
    )?.outcome;

  const history = rule
    ? runs.filter(
        (r) =>
          r.rule_key === rule.rule_key ||
          (rule.rule_version_id && r.rule_version_id === rule.rule_version_id),
      )
    : [];

  return (
    <>
      <PageHeader
        title="Rules"
        subtitle="Authorization contracts & Cedar policies verified on every release"
      >
        <Button onClick={() => setModalOpen(true)}>
          <Plus size={16} /> New rule
        </Button>
      </PageHeader>
      {modalOpen && (
        <CreateRuleModal
          close={() => setModalOpen(false)}
          onCreated={reload}
        />
      )}
      <div className="grid">
        {rules.length ? (
          <div className="grid two">
            <Card>
              <DataTable
                rows={rules}
                href={(r) => "/rules/" + r.rule_key}
                columns={[
                  ["Rule", (r) => r.rule_key],
                  ["Version", (r) => "v" + (r.version ?? 1)],
                  ["Kind", (r) => r.kind],
                  [
                    "Latest verdict",
                    (r) => latestFor(r) || "",
                    (r) =>
                      latestFor(r) ? (
                        <VerdictBadge verdict={latestFor(r)} />
                      ) : (
                        "No runs"
                      ),
                  ],
                ]}
              />
            </Card>
            <Card>
              {rule ? (
                <>
                  <div className="row">
                    <h2>
                      {rule.rule_key} contract (v{rule.version ?? 1})
                    </h2>
                    {rule.approved === true && (
                      <span className="pill PASS">Approved</span>
                    )}
                    {rule.approved === false && (
                      <span className="pill FAIL">Unapproved</span>
                    )}
                  </div>
                  {(rule.sha256 || history[0]?.rule_sha256) && (
                    <HashChip hash={rule.sha256 || history[0].rule_sha256} />
                  )}
                  <JsonViewer value={rule.rule_json || rule} />
                </>
              ) : (
                <EmptyState>Rule unavailable.</EmptyState>
              )}
            </Card>
          </div>
        ) : (
          <EmptyState
            action={
              <Button onClick={() => setModalOpen(true)}>
                <Plus size={16} /> Create first rule
              </Button>
            }
          >
            No verification rules created for this project yet.
          </EmptyState>
        )}

        {id && rule && (
          <Card>
            <h2>Run history · {rule.rule_key}</h2>
            {history.length ? (
              <RunTable rows={history} />
            ) : (
              <p>No recent runs recorded for this rule.</p>
            )}
          </Card>
        )}

        <Card>
          <div className="row">
            <h2>Cedar policies</h2>
            <span className="pill">{cedarPolicies.length}</span>
          </div>
          {cedarPolicies.length ? (
            <div className="grid">
              {cedarPolicies.map((policy) => (
                <Card key={policy.cedar_policy_id}>
                  <div className="row">
                    <strong>
                      {policy.policy_key} · v{policy.version}
                    </strong>
                    {policy.sha256 && (
                      <span className="push">
                        <HashChip hash={policy.sha256} />
                      </span>
                    )}
                  </div>
                  {policy.policy_text && <pre tabIndex={0}>{policy.policy_text}</pre>}
                  {policy.schema_json && (
                    <JsonViewer
                      collapse="Cedar schema"
                      value={policy.schema_json}
                    />
                  )}
                </Card>
              ))}
            </div>
          ) : (
            <p>No Cedar policies bound to this project.</p>
          )}
        </Card>
      </div>
    </>
  );
}

export default function Rules(props) {
  const auth = useAuth();
  if (mock) return <MockRules {...props} />;
  return <LiveRules token={auth.token} projectId={auth.activeProjectId} />;
}
