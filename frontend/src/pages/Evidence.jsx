import { Card } from "../components/ui/Card";
import { Button } from "../components/ui/Button";
import { DisabledFeature } from "../components/ui/DisabledFeature";
import { Skeleton } from "../components/ui/Skeleton";
import { ErrorState } from "../components/ui/ErrorState";
import { EmptyState } from "../components/ui/EmptyState";
import { PageHeader } from "../components/layout/PageHeader";
import { HashChip } from "../components/domain/HashChip";
import { JsonViewer } from "../components/domain/JsonViewer";
import { VerdictBadge } from "../components/domain/VerdictBadge";
import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import {
  FileJson,
  ArrowUpRight,
  Search,
  ChevronRight,
  Fingerprint,
  Download,
  PenLine,
  ShieldCheck,
  ShieldAlert,
} from "lucide-react";
import { canonicalJson, sha256Hex } from "../lib/format";
import { mock } from "../lib/api";
import { useAuth } from "../lib/auth";
import { useLiveAsync } from "../lib/hooks/useLiveAsync";
import { getRunEvidence, listProjectEvidence } from "../lib/liveApi";

function MockEvidence({ evidence, runs }) {
  const [id, set] = useState(""),
    [q, search] = useState(""),
    [release, filter] = useState("");
  const releases = [...new Set(evidence.map(([r]) => r))];
  const key = (item) => runs.find((r) => r.run_id === item.run_id)?.rule_key;
  const rows = evidence.filter(
    ([r, item]) =>
      (!release || release === r) &&
      [r, item.run_id, item.rule_sha256, key(item), item.outcome]
        .join(" ")
        .toLowerCase()
        .includes(q.trim().toLowerCase()),
  );
  const selected = rows.find(([, item]) => item.run_id === id) || rows[0];
  const item = selected?.[1];
  return (
    <>
      <PageHeader
        title="Evidence"
        subtitle="Inspect the verification records behind each release."
      >
        <DisabledFeature>
          <Download size={16} /> Export
        </DisabledFeature>
        <DisabledFeature>
          <PenLine size={16} /> Sign
        </DisabledFeature>
      </PageHeader>
      <div className="grid">
        <div className="grid library">
          <Card className="register">
            <div className="row">
              <h2>Evidence library</h2>
              <span className="pill">{rows.length}</span>
            </div>
            <div className="row tools">
              <label>
                <Search size={17} />
                <input
                  aria-label="Find evidence"
                  placeholder="Search ID, rule or hash"
                  value={q}
                  onChange={(e) => search(e.target.value)}
                />
              </label>
              <select
                aria-label="Release"
                value={release}
                onChange={(e) => filter(e.target.value)}
              >
                <option value="">All releases</option>
                {releases.map((r) => (
                  <option key={r}>{r}</option>
                ))}
              </select>
            </div>
            <div className="records">
              {rows.map(([r, x]) => (
                <button
                  key={x.run_id}
                  aria-pressed={x === item}
                  onClick={() => set(x.run_id)}
                >
                  <span className="tile">
                    <FileJson size={20} />
                  </span>
                  <span>
                    <code>{x.run_id}</code>
                    <span>
                      {key(x)} · {r}
                    </span>
                  </span>
                  <span className="push pill">Unsigned</span>
                  <ChevronRight size={16} />
                </button>
              ))}
              {!item && (
                <div>
                  No matching records.{" "}
                  <button
                    onClick={() => {
                      filter("");
                      search("");
                    }}
                  >
                    Clear filters
                  </button>
                </div>
              )}
            </div>
          </Card>
          <Card delay={2} className="preview">
            {item ? (
              <>
                <div className="row">
                  <h2>Redacted preview</h2>
                  <span className="pill">Sample</span>
                  <Link className="push" to={"/runs/" + item.run_id}>
                    View run <ArrowUpRight size={16} />
                  </Link>
                </div>
                <div key={item.run_id + "-title"} className="row recordTitle">
                  <strong>{key(item)}</strong> · {selected[0]}
                  <VerdictBadge verdict={item.outcome} />
                </div>
                <div className="row digest">
                  <Fingerprint size={18} />
                  Rule SHA-256
                  <HashChip hash={item.rule_sha256} />
                </div>
                <JsonViewer key={item.run_id} value={item} />
                <p>Export and signing arrive in a later release.</p>
              </>
            ) : (
              <p>Choose a record to inspect its details.</p>
            )}
          </Card>
        </div>
      </div>
    </>
  );
}

function LiveEvidence({ token, projectId }) {
  const [id, setId] = useState("");
  const [q, search] = useState("");
  const [release, filter] = useState("");
  const [hashCheck, setHashCheck] = useState(null);

  const { data: records, loading, error, reload } = useLiveAsync(
    (signal) => listProjectEvidence(token, projectId, signal),
    [projectId],
    Boolean(token && projectId),
  );

  const items = records || [];
  const releases = [...new Set(items.map((x) => x.release).filter(Boolean))];
  const rows = items.filter(
    (item) =>
      (!release || release === item.release) &&
      [
        item.release,
        item.run_id,
        item.rule_sha256,
        item.evidence_hash,
        item.rule_key,
        item.outcome,
      ]
        .join(" ")
        .toLowerCase()
        .includes(q.trim().toLowerCase()),
  );

  const selected = rows.find((x) => x.run_id === id) || rows[0] || null;
  const selectedRunId = selected?.run_id || "";

  const { data: fullEvidence } = useLiveAsync(
    (signal) => getRunEvidence(token, selectedRunId, signal),
    [selectedRunId],
    Boolean(token && selectedRunId),
  );

  const item = fullEvidence?.run_id === selectedRunId ? fullEvidence : selected;
  const manifest = item?.evidence_json || item || null;

  useEffect(() => {
    let active = true;
    setHashCheck(null);
    if (!manifest) return undefined;

    const canonical = canonicalJson(manifest);
    sha256Hex(canonical).then(
      (computed) => {
        if (!active) return;
        const expected = item?.evidence_hash || "";
        const match = expected
          ? computed.toLowerCase() === expected.toLowerCase()
          : null;
        setHashCheck({ computed, expected, match, canonical });
      },
      () => {
        if (active) setHashCheck({ error: "WebCrypto SHA-256 unavailable." });
      },
    );
    return () => {
      active = false;
    };
  }, [item?.run_id, item?.evidence_hash, manifest]);

  function handleExport() {
    if (!manifest || !item) return;
    const payload = hashCheck?.canonical || canonicalJson(manifest);
    const blob = new Blob([payload], { type: "application/json;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = `verifystack-evidence-${item.run_id}.json`;
    document.body.appendChild(link);
    link.click();
    link.remove();
    URL.revokeObjectURL(url);
  }

  async function verifyManual() {
    if (!manifest) return;
    const canonical = canonicalJson(manifest);
    const computed = await sha256Hex(canonical);
    const expected = item?.evidence_hash || "";
    setHashCheck({
      computed,
      expected,
      match: expected ? computed.toLowerCase() === expected.toLowerCase() : null,
      canonical,
    });
  }

  if (loading && !records) return <Skeleton />;
  if (error) return <ErrorState error={error} reload={reload} />;
  if (!items.length) {
    return (
      <>
        <PageHeader
          title="Evidence"
          subtitle="Inspect the verification records behind each release."
        />
        <EmptyState action={<button onClick={reload}>Refresh</button>}>
          No hosted verification evidence recorded for this project yet.
        </EmptyState>
      </>
    );
  }

  return (
    <>
      <PageHeader
        title="Evidence"
        subtitle="Inspect, verify, and export canonical verification records."
      >
        <Button onClick={handleExport} disabled={!manifest}>
          <Download size={16} /> Export
        </Button>
        <Button
          variant="ghost"
          onClick={verifyManual}
          disabled={!manifest}
        >
          <Fingerprint size={16} /> Verify SHA-256
        </Button>
      </PageHeader>
      <div className="grid">
        <div className="grid library">
          <Card className="register">
            <div className="row">
              <h2>Evidence library</h2>
              <span className="pill">{rows.length}</span>
            </div>
            <div className="row tools">
              <label>
                <Search size={17} />
                <input
                  aria-label="Find evidence"
                  placeholder="Search ID, rule or hash"
                  value={q}
                  onChange={(e) => search(e.target.value)}
                />
              </label>
              <select
                aria-label="Release"
                value={release}
                onChange={(e) => filter(e.target.value)}
              >
                <option value="">All releases</option>
                {releases.map((r) => (
                  <option key={r} value={r}>
                    {r}
                  </option>
                ))}
              </select>
            </div>
            <div className="records">
              {rows.map((x) => (
                <button
                  key={x.run_id}
                  aria-pressed={x.run_id === item?.run_id}
                  onClick={() => setId(x.run_id)}
                >
                  <span className="tile">
                    <FileJson size={20} />
                  </span>
                  <span>
                    <code>{x.run_id}</code>
                    <span>
                      {x.rule_key} · {x.release}
                    </span>
                  </span>
                  <span className="push pill">{x.signing_status || "unsigned"}</span>
                  <ChevronRight size={16} />
                </button>
              ))}
              {!rows.length && (
                <div>
                  No matching records.{" "}
                  <button
                    onClick={() => {
                      filter("");
                      search("");
                    }}
                  >
                    Clear filters
                  </button>
                </div>
              )}
            </div>
          </Card>
          <Card delay={2} className="preview">
            {item ? (
              <>
                <div className="row">
                  <h2>Canonical manifest</h2>
                  {hashCheck?.match === true && (
                    <span className="pill PASS">
                      <ShieldCheck size={14} /> SHA-256 verified
                    </span>
                  )}
                  {hashCheck?.match === false && (
                    <span className="pill FAIL">
                      <ShieldAlert size={14} /> SHA-256 mismatch
                    </span>
                  )}
                  <Link className="push" to={"/runs/" + item.run_id}>
                    View run <ArrowUpRight size={16} />
                  </Link>
                </div>
                <div key={item.run_id + "-title"} className="row recordTitle">
                  <strong>{item.rule_key}</strong> · {item.release}
                  <VerdictBadge verdict={item.outcome} />
                </div>
                {item.rule_sha256 && (
                  <div className="row digest">
                    <Fingerprint size={18} />
                    Rule SHA-256
                    <HashChip hash={item.rule_sha256} />
                  </div>
                )}
                {item.evidence_hash && (
                  <div className="row digest">
                    <Fingerprint size={18} />
                    Recorded Evidence SHA-256
                    <HashChip hash={item.evidence_hash} />
                  </div>
                )}
                {hashCheck?.computed && (
                  <div className="row digest">
                    <ShieldCheck size={18} />
                    WebCrypto Computed SHA-256
                    <HashChip hash={hashCheck.computed} />
                  </div>
                )}
                {hashCheck?.error && <div role="alert">{hashCheck.error}</div>}
                <JsonViewer key={item.run_id} value={manifest} />
              </>
            ) : (
              <p>Choose a record to inspect its details.</p>
            )}
          </Card>
        </div>
      </div>
    </>
  );
}

export default function Evidence(props) {
  const auth = useAuth();
  if (mock) return <MockEvidence {...props} />;
  return <LiveEvidence token={auth.token} projectId={auth.activeProjectId} />;
}
