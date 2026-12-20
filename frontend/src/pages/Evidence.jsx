import { Card } from "../components/ui/Card";
import { DisabledFeature } from "../components/ui/DisabledFeature";
import { PageHeader } from "../components/layout/PageHeader";
import { HashChip } from "../components/domain/HashChip";
import { JsonViewer } from "../components/domain/JsonViewer";

import { VerdictBadge } from "../components/domain/VerdictBadge";
import { useState } from "react";
import { Link } from "react-router-dom";
import {
  FileJson,
  ArrowUpRight,
  Search,
  ChevronRight,
  Fingerprint,
  Download,
  PenLine,
} from "lucide-react";
export default function Evidence({ evidence, runs }) {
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
