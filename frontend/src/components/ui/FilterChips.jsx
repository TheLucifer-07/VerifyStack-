import { useId } from "react";
import { ActiveBackground } from "./Motion";
export function FilterChips({ items, value, onChange }) {
  const group = useId();
  return (
    <div className="chips" tabIndex={0}>
      {items.map((v) => (
        <button key={v} aria-pressed={value === v} onClick={() => onChange(v)}>
          {value === v && <ActiveBackground id={group} />}
          {v}
        </button>
      ))}
    </div>
  );
}
