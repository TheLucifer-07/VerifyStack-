export function Toast({ message }) {
  return (
    <span role="status" aria-live="polite">
      {message && <span className="toast">{message}</span>}
    </span>
  );
}
