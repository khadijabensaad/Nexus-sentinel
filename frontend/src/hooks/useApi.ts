import { useCallback, useEffect, useRef, useState } from "react";
import { api, ApiError } from "@/services/api";
import { useLive } from "@/services/ws";
import { useUI } from "@/stores/ui";

interface Options {
  /** WebSocket channels whose events should trigger a (debounced) refetch */
  live?: string[];
  /** polling interval in ms (in addition to WS) */
  poll?: number;
  enabled?: boolean;
}

/**
 * Fetch hook with honest states: loading, error (never replaced by fake data), data.
 * Refetches when the mode changes or when listed WS channels receive events.
 */
export function useApi<T>(path: string | null, opts: Options = {}) {
  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState<ApiError | null>(null);
  const [loading, setLoading] = useState<boolean>(!!path);
  const mode = useUI((s) => s.mode);
  const live = opts.live ?? [];
  const versionKey = useLive((s) => live.map((c) => s.version[c] ?? 0).join("."));
  const seq = useRef(0);

  const load = useCallback(async (quiet = false) => {
    if (!path || opts.enabled === false) return;
    const my = ++seq.current;
    if (!quiet) setLoading(true);
    try {
      const res = await api<T>(path);
      if (my === seq.current) {
        setData(res);
        setError(null);
      }
    } catch (e) {
      if (my === seq.current) setError(e instanceof ApiError ? e : new ApiError(0, String(e)));
    } finally {
      if (my === seq.current) setLoading(false);
    }
  }, [path, opts.enabled]);

  useEffect(() => { load(); }, [load, mode]);

  useEffect(() => {
    if (!versionKey || versionKey.split(".").every((v) => v === "0")) return;
    const t = window.setTimeout(() => load(true), 600);
    return () => window.clearTimeout(t);
  }, [versionKey, load]);

  useEffect(() => {
    if (!opts.poll) return;
    const t = window.setInterval(() => load(true), opts.poll);
    return () => window.clearInterval(t);
  }, [opts.poll, load]);

  return { data, error, loading, reload: () => load(true), setData };
}
