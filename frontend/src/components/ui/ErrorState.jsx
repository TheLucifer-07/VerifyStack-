export function ErrorState({ error, reload }) {
  return (
    <section className="card" role="alert">
      <p>{error.message}</p>
      <button onClick={reload}>Retry</button>
    </section>
  );
}
