export function PageHeader({ title, subtitle, children }) {
  return (
    <div className="row heading">
      <div>
        <h1>{title}</h1>
        {subtitle}
      </div>
      <div className="row">{children}</div>
    </div>
  );
}
