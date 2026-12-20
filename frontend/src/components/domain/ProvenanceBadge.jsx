export function ProvenanceBadge({ source }) {
  return (
    <span
      className="pill"
      title={
        source === "local"
          ? "Local runs cannot promote a release"
          : "Hosted verification"
      }
    >
      {source}
    </span>
  );
}
