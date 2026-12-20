import { useState, useEffect } from "react";
export function useAsync(load) {
  const [state, set] = useState({ loading: true }),
    [key, bump] = useState(0);
  useEffect(() => {
    let active = true;
    set({ loading: true });
    load().then(
      (data) => {
        if (active) set({ data });
      },
      (error) => {
        if (active) set({ error });
      },
    );
    return () => {
      active = false;
    };
  }, [load, key]);
  return { ...state, reload: () => bump((n) => n + 1) };
}
