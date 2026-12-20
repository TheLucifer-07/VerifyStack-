import { useEffect, useState } from "react";
import { Link, useParams, useSearchParams } from "react-router-dom";
import { PageHeader } from "../components/layout/PageHeader";
import { JsonViewer } from "../components/domain/JsonViewer";
import { projectRuns, runDetail } from "../lib/liveApi";

// Keep the access token in memory. Reloading the app clears it.
let sessionToken = "";

export default function LiveRuns() {
  const { id } = useParams();
  const [query] = useSearchParams();
  const cursor = query.get("cursor") || "";
  const [token, setToken] = useState(sessionToken);
  const [retry, setRetry] = useState(0);
  const [result, setResult] = useState(null);
  const key = JSON.stringify([id, cursor, retry]);

  useEffect(() => {
    if (!token) return;
    const controller = new AbortController();
    const request = id
      ? runDetail(token, id, controller.signal)
      : projectRuns(token, cursor, controller.signal);
    request.then(
      (data) => { if (!controller.signal.aborted) setResult({ key, data }); },
      (error) => { if (!controller.signal.aborted) setResult({ key, error }); },
    );
    return () => controller.abort();
  }, [token, id, cursor, key]);

  const current = result?.key === key ? result : null;
  return (
    <>
      <PageHeader title={id ? "Verification run" : "Live verifications"}
        subtitle="Results from the VerifyStack API">
        {token && <button onClick={() => {
          sessionToken = "";
          setToken("");
          setResult(null);
        }}>Disconnect</button>}
      </PageHeader>
      {!token ? (
        <form className="card" onSubmit={(event) => {
          event.preventDefault();
          const input = event.currentTarget.elements.namedItem("accessToken");
          const value = input.value.trim();
          if (!value) return;
          sessionToken = value;
          input.value = "";
          setToken(value);
        }}>
          <p>Use a short-lived Cognito access token for your authorized project.</p>
          <label htmlFor="access-token">Access token</label>{" "}
          <input id="access-token" name="accessToken" type="password"
            autoComplete="off" spellCheck={false} required />
          <button className="primary" type="submit">Connect</button>
        </form>
      ) : !current ? <p role="status">Loading verification data…</p>
        : current.error ? (
          <section className="card" role="alert">
            <p>{current.error.message}</p>
            <button onClick={() => setRetry(retry + 1)}>Retry</button>
          </section>
        ) : id ? <Detail data={current.data} />
          : <RunList data={current.data} cursor={cursor} />}
    </>
  );
}

function RunList({ data, cursor }) {
  return (
    <section className="card">
      <h2>Run history</h2>
      {data.items.length ? (
        <ul>
          {data.items.map((run) => (
            <li key={run.run_id}>
              <Link to={"/runs/" + run.run_id}>{run.run_id}</Link> {run.state}
            </li>
          ))}
        </ul>
      ) : <p>No runs on this page.</p>}
      {cursor && <Link to="/runs">First page</Link>}
      {data.next_cursor && <Link to={"/runs?" + new URLSearchParams({cursor: data.next_cursor})}>Next page</Link>}
    </section>
  );
}

function Detail({ data }) {
  return (
    <div className="grid">
      <section className="card">
        <h2>Run status</h2>
        <p>{data.run.state}</p>
        {data.result ? <p>{data.result.outcome} · {data.result.reason}</p>
          : <p>No result has been recorded.</p>}
        {data.run.terminal_reason && <p>{data.run.terminal_reason}</p>}
        <JsonViewer collapse="Run metadata" value={data.run} />
      </section>
      <section className="card">
        <h2>Observations and evidence</h2>
        <JsonViewer collapse="Probe observations" value={data.observations} />
        {data.result && <JsonViewer collapse="Result and evidence" value={data.result} />}
      </section>
    </div>
  );
}
