import { useCallback, useEffect, useRef, useState } from "react";

// Polls `fn` every `ms` while enabled. The backend has no WebSocket yet, so "live" = short polling.
export function usePolling(fn, ms, enabled = true) {
  const [state, setState] = useState({ data: null, error: null, updatedAt: null, loading: true });
  const fnRef = useRef(fn);
  fnRef.current = fn;
  const run = useCallback(async () => {
    try {
      const data = await fnRef.current();
      setState({ data, error: null, updatedAt: new Date(), loading: false });
    } catch (error) {
      setState((s) => ({ ...s, error, loading: false }));
    }
  }, []);
  useEffect(() => {
    run();
    if (!enabled) return undefined;
    const id = setInterval(run, ms);
    return () => clearInterval(id);
  }, [run, ms, enabled]);
  return { ...state, reload: run };
}
