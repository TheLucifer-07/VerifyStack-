export function DisabledFeature({ children }) {
  return (
    <span title="Coming soon" tabIndex={0}>
      <button disabled>
        {children}
        <span className="sr">Coming soon</span>
      </button>
    </span>
  );
}
