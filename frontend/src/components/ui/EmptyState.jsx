import { Link } from "react-router-dom";
export function EmptyState({ children = "Nothing to display yet.", action }) {
  return (
    <section className="card">
      <p>{children}</p>
      {action || <Link to="/">Back to overview</Link>}
    </section>
  );
}
