import { useCallback, useEffect, useRef, useState } from "react";

export function useLiveAsync(load, deps = [], enabled = true) {
  const [nonce, setNonce] = useState(0);
  const loadRef = useRef(load);
  loadRef.current = load;
  const depKey = JSON.stringify(deps);

  const [state, setState] = useState({
    data: null,
    error: null,
    loading: Boolean(enabled),
  });

  const reload = useCallback(() => {
    setNonce((n) => n + 1);
  }, []);

  useEffect(() => {
    if (!enabled) {
      setState({ data: null, error: null, loading: false });
      return undefined;
    }
    const controller = new AbortController();
    setState((prev) => ({ data: prev.data, error: null, loading: true }));

    Promise.resolve(loadRef.current(controller.signal)).then(
      (data) => {
        if (!controller.signal.aborted) {
          setState({ data, error: null, loading: false });
        }
      },
      (error) => {
        if (!controller.signal.aborted && error?.name !== "AbortError") {
          setState({ data: null, error, loading: false });
        }
      },
    );

    return () => controller.abort();
  }, [enabled, nonce, depKey]);

  return { ...state, reload };
}
