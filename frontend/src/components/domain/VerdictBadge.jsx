import { TriangleAlert } from "lucide-react";
export function VerdictBadge({ verdict, size, count }) {
  return (
    <span className={"pill " + verdict + " " + (size || "")}>
      {verdict === "ERROR" ? (
        <TriangleAlert size={14} aria-hidden="true" />
      ) : (
        <i />
      )}
      {count} {verdict}
    </span>
  );
}
