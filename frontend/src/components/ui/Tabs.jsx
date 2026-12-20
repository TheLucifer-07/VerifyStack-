import { FilterChips } from "./FilterChips";
export function Tabs(props) {
  return (
    <div role="group" aria-label="Select view">
      <FilterChips {...props} />
    </div>
  );
}
