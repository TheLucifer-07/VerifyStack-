import { useState, useId } from "react";
import { Link } from "react-router-dom";
import {
  ShieldCheck,
  CircleCheck,
  Layers,
  Clock3,
  ChartNoAxesCombined,
  Zap,
  Box,
  BookOpen,
  ArrowUpRight,
} from "lucide-react";
import hills from "../../art/hills.png";
import { ago, parseTimestampMs } from "../../lib/format";
import { mock } from "../../lib/api";
import { MetricValue } from "../ui/Motion";
import { SecurityScene } from "./SecurityScene";

// Local, per-card adaptation of React Bits Spotlight Card.
function followSpotlight(event) {
  if (
    event.pointerType !== "mouse" ||
    matchMedia("(prefers-reduced-motion: reduce)").matches
  )
    return;
  const card = event.currentTarget;
  const rect = card.getBoundingClientRect();
  card.style.setProperty("--spot-x", event.clientX - rect.left + "px");
  card.style.setProperty("--spot-y", event.clientY - rect.top + "px");
}

function moveLight(event) {
  if (
    event.pointerType !== "mouse" ||
    matchMedia("(prefers-reduced-motion: reduce)").matches
  )
    return;
  const banner = event.currentTarget;
  const bounds = banner.getBoundingClientRect();
  banner.style.setProperty(
    "--shine-x",
    ((event.clientX - bounds.left) / bounds.width) * 100 + "%",
  );
}

function Trend({ values, large = false, labels = [] }) {
  const [hover, setHover] = useState(null);
  const id = useId(),
    w = large ? 418 : 94,
    h = large ? 142 : 32;
  if (!values.length) return <p>No completed runs</p>;
  const max = Math.max(1, ...values);
  const points = values.map((v, i) => [
    (w * i) / Math.max(1, values.length - 1),
    h - (v * h) / max,
  ]);
  const active = hover ?? points.length - 1;
  const path = points.reduce((d, [x, y], i) => {
    if (!i) return "M0 " + y;
    const [px, py] = points[i - 1],
      m = (px + x) / 2;
    return d + " C" + [m, py, m, y, x, y].join(" ");
  }, "");
  return (
    <svg
      className={large ? "plot" : "spark"}
      viewBox={large ? "-28 -28 474 198" : "-2 -3 98 38"}
      onPointerLeave={() => setHover(null)}
      tabIndex={large ? 0 : undefined}
      onBlur={() => setHover(null)}
      onKeyDown={
        large
          ? (event) => {
              const next = {
                ArrowLeft: active - 1,
                ArrowRight: active + 1,
                Home: 0,
                End: points.length - 1,
              }[event.key];
              if (typeof next !== "number") return;
              event.preventDefault();
              setHover(Math.max(0, Math.min(points.length - 1, next)));
            }
          : undefined
      }
      aria-hidden={!large}
      aria-label={
        large
          ? "Completed verifications per interval, UTC. Use left and right arrows. " +
            labels[active] +
            " UTC, " +
            values[active] +
            " runs"
          : undefined
      }
    >
      <defs>
        <linearGradient id={id} x2="0" y2="100%">
          <stop stopColor="currentColor" stopOpacity=".24" />
          <stop offset="1" stopColor="currentColor" stopOpacity=".01" />
        </linearGradient>
      </defs>
      {large &&
        Array.from({ length: Math.min(max, 4) + 1 }, (_, i) =>
          Math.round((i * max) / Math.min(4, max)),
        ).map((v) => (
          <g key={v} transform={"translate(0 " + (h - (v * h) / max) + ")"}>
            <path d="M0 0H418" stroke="var(--border)" />
            <text x="-18" y="4">
              {v}
            </text>
          </g>
        ))}
      <path
        className="areaFill"
        d={path + " L" + points.at(-1)[0] + " " + h + "H0Z"}
        fill={"url(#" + id + ")"}
      />
      <path
        className="trace"
        pathLength="1"
        d={path}
        fill="none"
        stroke="currentColor"
        strokeWidth={large ? 1.6 : 1.4}
      />
      {!large && (
        <circle
          className="sparkEnd"
          cx={points.at(-1)[0]}
          cy={points.at(-1)[1]}
          r="2"
          fill="currentColor"
          opacity="0"
        />
      )}
      {large && hover !== null && (
        <g
          className="chartGuide"
          pointerEvents="none"
          style={{ transform: "translateX(" + points[active][0] + "px)" }}
        >
          <path
            d={"M0 0V" + h}
            stroke="currentColor"
            strokeDasharray="3 3"
            opacity=".55"
          />
          <circle
            key={active}
            cy={points[active][1]}
            r="10"
            fill="currentColor"
            opacity=".17"
          />
        </g>
      )}
      {large &&
        points.map(([x, y], i) => (
          <g
            className="plotPoint"
            style={{ "--point": i }}
            key={i}
            onPointerEnter={() => setHover(i)}
          >
            <rect x={x - 40} width="80" height={h} fill="transparent" />
            <path
              d={"M" + x + " 0V" + h}
              stroke="var(--border)"
              opacity=".65"
            />
            <circle
              cx={x}
              cy={y}
              r="4"
              fill="currentColor"
              stroke="var(--surface)"
              strokeWidth="1.4"
            >
              <title>
                {labels[i]} UTC · {values[i]} {values[i] === 1 ? "run" : "runs"}
              </title>
            </circle>
            {
              <g
                transform={"translate(" + x + " " + (y - 16) + ")"}
                className="chartTip"
                aria-hidden={i !== active}
                pointerEvents="none"
              >
                <rect
                  x="-25"
                  y="-10"
                  width="50"
                  height="19"
                  rx="9"
                  fill="#123d32"
                />
                <text
                  style={{ fill: "white", fontWeight: 700 }}
                  textAnchor="middle"
                  y="3"
                >
                  {values[i]} {values[i] === 1 ? "run" : "runs"}
                </text>
              </g>
            }
            <text x={x} y="162" textAnchor="middle">
              {labels[i]}
            </text>
          </g>
        ))}
    </svg>
  );
}
function VerificationChart({ history }) {
  const [minutes, set] = useState(60);
  const unit = minutes * 60000,
    end = Math.floor(parseTimestampMs(history.at(-1)?.completed_at) / unit);
  const bins = history.length
    ? Array.from({ length: 6 }, (_, i) => end - 5 + i)
    : [];
  return (
    <section className="emeraldPanel analytics">
      <h2>
        <ChartNoAxesCombined />
        Verification Overview
        <select
          aria-label="Interval"
          value={minutes}
          onChange={(e) => set(Number(e.target.value))}
        >
          {[60, 30, 15].map((m) => (
            <option key={m} value={m}>
              {m} min
            </option>
          ))}
        </select>
      </h2>
      <p className="sr">Completed runs · UTC</p>
      <Trend
        key={minutes}
        large
        values={bins.map(
          (b) =>
            history.filter(
              (r) => Math.floor(parseTimestampMs(r.completed_at) / unit) === b,
            ).length,
        )}
        labels={bins.map((b) => new Date(b * unit).toISOString().slice(11, 16))}
      />
    </section>
  );
}
function Metrics({ history, rules }) {
  const n = history.length;
  const seen = new Set();
  let passed = 0;
  const rates = history.map(
    (r, i) => (100 * (passed += Number(r.outcome === "PASS"))) / (i + 1),
  );
  const seconds = history
    .map((r) => (parseTimestampMs(r.completed_at) - parseTimestampMs(r.started_at)) / 1000)
    .filter((s) => Number.isFinite(s) && s >= 0);
  return (
    <div className="numbers">
      {[
        [
          ShieldCheck,
          "Total Verifications",
          n,
          history.map((_, i) => i + 1),
          "All completed runs",
        ],
        [
          CircleCheck,
          "Success Rate",
          n ? rates.at(-1).toFixed(1) + "%" : "—",
          rates,
          passed + " passed",
        ],
        [
          Layers,
          "Verification Rules",
          rules.length,
          history.map((r) => seen.add(r.rule_key).size),
          "",
        ],
        [
          Clock3,
          "Avg. Runtime",
          seconds.length
            ? (seconds.reduce((a, b) => a + b, 0) / seconds.length).toFixed(1) +
              "s"
            : "—",
          seconds,
          seconds.length + " timed runs",
        ],
      ].map(([Icon, label, value, series, note]) => (
        <section
          onPointerMove={followSpotlight}
          className="emeraldPanel number spotlight"
          key={label}
        >
          <span>
            <Icon />
            {label}
          </span>
          <MetricValue value={value} />
          {series.length > 1 && <Trend values={series} />}
          <small>{note}</small>
        </section>
      ))}
    </div>
  );
}
function Timeline({ history }) {
  return (
    <section className="emeraldPanel timeline">
      <h2>
        <Zap />
        Recent Activity<Link to="/runs">View all →</Link>
      </h2>
      {!history.length && <p>No completed runs</p>}
      {history
        .slice(-4)
        .reverse()
        .map((r) => (
          <Link key={r.run_id} to={"/runs/" + r.run_id}>
            <i data-result={r.outcome}>
              {r.outcome === "PASS" ? "✓" : r.outcome === "FAIL" ? "×" : "!"}
            </i>
            <span>
              Verification{" "}
              {{
                PASS: "passed",
                FAIL: "failed",
                INCONCLUSIVE: "inconclusive",
                ERROR: "error",
              }[r.outcome] || r.outcome}
              <small>
                {r.rule_key} ·{" "}
                <time title={r.completed_at}>{ago(r.completed_at)}</time>
              </small>
            </span>
          </Link>
        ))}
    </section>
  );
}
function Posture({ result, release }) {
  const total = result.counts.reduce((a, b) => a + b, 0),
    passed = result.counts[0];
  return (
    <section className="emeraldPanel posture">
      <h2>
        <ShieldCheck />
        Security Posture
      </h2>
      <p>Hosted checks for release {release}</p>
      <div className="dial">
        <svg viewBox="0 0 120 120" aria-hidden="true">
          <circle cx="60" cy="60" r="54" />
          <circle
            style={{ "--ratio": total ? passed / total : 0 }}
            className="trace"
            cx="60"
            cy="60"
            r="54"
            pathLength="1"
            strokeDasharray={(total ? passed / total : 0) + " 1"}
          />
        </svg>
        <strong>{total ? passed + "/" + total : "—"}</strong>Checks passed
      </div>
      <Link to="/releases">
        Gate · {result.status}
        <ArrowUpRight size={14} />
      </Link>
    </section>
  );
}
export function Dashboard({ rules, runs, release, result, action }) {
  const history = runs
    .filter((r) => Number.isFinite(parseTimestampMs(r.completed_at)))
    .sort((a, b) => parseTimestampMs(a.completed_at) - parseTimestampMs(b.completed_at));
  return (
    <div className="dashboard">
      <section className="welcome" onPointerMove={moveLight}>
        <SecurityScene />
        <div>
          <span>{mock ? "Sample workspace" : "Workspace"}</span>
          <h1>VerifyStack</h1>
          <p>
            Continuous Authorization Verification for Secure &amp; Trusted
            Deployments.
          </p>
          <div>
            {action}
            <Link to="/rules">
              <BookOpen size={16} />
              View rules
            </Link>
          </div>
        </div>
      </section>
      <Metrics rules={rules} history={history} />
      <div className="insights">
        <VerificationChart history={history} />
        <Timeline history={history} />
        <Posture release={release} result={result} />
      </div>
      <div className="footCards">
        <section className="emeraldPanel ruleShelf">
          <h2>
            <Box />
            Your Rules<Link to="/rules">View all rules →</Link>
          </h2>
          <div>
            {rules.slice(0, 4).map(({ rule_key, owner_path }, i) => {
              const latest = runs.find((r) => r.rule_key === rule_key);
              const Icon = [Layers, ShieldCheck, Clock3, Box][i];
              return (
                <Link
                  onPointerMove={followSpotlight}
                  className="spotlight"
                  to={"/rules/" + rule_key}
                  key={rule_key}
                >
                  <Icon />
                  <span>
                    <b>
                      {owner_path?.split("/").filter(Boolean).at(-2) ||
                        rule_key}
                    </b>
                    <small>{rule_key}</small>
                  </span>
                  <em data-result={latest?.outcome}>
                    {latest?.outcome || "Unknown"}
                  </em>
                  →
                </Link>
              );
            })}
          </div>
          {!rules.length && <p>No rules available</p>}
        </section>
        <blockquote>
          <img
            src={hills}
            alt="“Security is not a feature, it’s a guarantee.” — VerifyStack"
          />
        </blockquote>
      </div>
    </div>
  );
}
