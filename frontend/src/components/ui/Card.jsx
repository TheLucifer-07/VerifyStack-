export function Card({ delay = 0, className = "", children }) {
  return (
    <section data-order={delay} className={"card " + className}>
      {children}
    </section>
  );
}
