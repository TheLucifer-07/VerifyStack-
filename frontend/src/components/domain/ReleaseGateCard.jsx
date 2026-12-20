import { Link } from "react-router-dom";
import { VerdictBadge } from "./VerdictBadge";
import { Card } from "../ui/Card";
import { verdicts } from "../../lib/format";
import { ShieldAlert, ShieldCheck, ChevronRight } from "lucide-react";
export function ReleaseGateCard({ status, counts, explanation, checks }) {
  const blocked = status === "Blocked",
    Icon = blocked ? ShieldAlert : ShieldCheck;
  return (
    <Card className={"hero gate " + (blocked ? "FAIL" : "PASS")}>
      <div className="row">
        <h2>Release readiness</h2>
        {checks && (
          <Link className="push" to="/releases">
            Compare releases <ChevronRight size={15} />
          </Link>
        )}
      </div>
      <div className="row big">
        <Icon size={40} />
        {status}
      </div>
      <p>
        {checks && blocked
          ? counts[0] +
            " of " +
            checks.length +
            " required hosted checks passed."
          : explanation}
      </p>
      {checks && blocked ? (
        <div className="blockers">
          {checks.map(([key, r]) =>
            !r ? (
              <b key={key}>{key} missing</b>
            ) : r.outcome === "PASS" ? null : (
              <Link key={key} to={"/runs/" + r.run_id}>
                <code>{key}</code>
                <VerdictBadge verdict={r.outcome} />
                <span>
                  {{
                    DENIAL_STATUS_VIOLATION: "Expected 403, received 200",
                    UNEXPECTED_RESPONSE: "Rate limited · 429",
                    EXECUTION_TIMEOUT: "Verification timed out",
                  }[r.reason] || r.reason}
                </span>
                <ChevronRight size={16} />
              </Link>
            ),
          )}
        </div>
      ) : (
        !checks && (
          <div className="row">
            {verdicts.map((v, i) => (
              <VerdictBadge key={v} verdict={v} count={counts[i]} />
            ))}
          </div>
        )
      )}
    </Card>
  );
}
