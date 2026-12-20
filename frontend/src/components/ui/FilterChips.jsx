export function FilterChips({ items, value, onChange }) {
  return (
    <div className="chips" tabIndex={0}>
      {items.map((v) => (
        <button key={v} aria-pressed={value === v} onClick={() => onChange(v)}>
          {v}
        </button>
      ))}
    </div>
  );
}
