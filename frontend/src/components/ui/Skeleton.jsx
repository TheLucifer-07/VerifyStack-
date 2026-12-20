export function Skeleton() {
  return (
    <div role="status" aria-label="Loading">
      <div className="shine" aria-hidden="true" />
      <div className="grid two loadingRows" aria-hidden="true">
        <div className="shine" />
        <div className="shine" />
      </div>
    </div>
  );
}
