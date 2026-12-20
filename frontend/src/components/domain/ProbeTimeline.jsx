import { Card } from "../ui/Card";
import { VerdictBadge } from "./VerdictBadge";
export function ProbeTimeline({ probes }) {
  return (
    <div className="grid probes">
      {probes.map(({ ordinal, status, control_ok, denial_match }, i) => {
        const v =
          control_ok || denial_match
            ? "PASS"
            : status === 200
              ? "FAIL"
              : "INCONCLUSIVE";
        return (
          <Card
            key={ordinal}
            delay={i * 2}
            className={v === "FAIL" ? "failed" : ""}
          >
            <small>Probe 0{ordinal}</small>
            <h3>
              {
                [
                  "Owner control",
                  "Challenger control",
                  "Cross-tenant read",
                  "Owner recheck",
                  "Challenger recheck",
                ][i]
              }
            </h3>
            <code>
              expect {i === 2 ? 403 : 200} · got {status}
            </code>
            <VerdictBadge verdict={v} />
          </Card>
        );
      })}
    </div>
  );
}
