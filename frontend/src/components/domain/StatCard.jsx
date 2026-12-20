import { VerdictBadge } from "./VerdictBadge";
export function StatCard({ label, value, verdict, delay }) {
  return (
    <div className="stat" title={label} data-order={delay}>
      <VerdictBadge verdict={verdict} />
      <strong>{value}</strong>
    </div>
  );
}
