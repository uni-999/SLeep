import { useCallback, useEffect, useState } from 'react';

export type Resource<T> = {
  /** The latest data for the current key; kept while it is being refreshed. */
  data: T | undefined;
  /** The error of the latest finished request for the current key. */
  error: Error | undefined;
  /** True until the request for the current key and reload has finished. */
  loading: boolean;
  reload: () => void;
};

// The outcome of the last finished request. Loading is derived from it
// rather than stored, so effects only set state when a request completes.
type Outcome<T> = {
  key: string;
  generation: number;
  data?: T;
  error?: Error;
};

/**
 * Loads data for a key and reloads it on demand, every `refreshMs`, or when
 * the caller bumps `version` (a parent's "refresh" button).
 *
 * `load` must be stable for a given key (wrap it in useCallback). Data of a
 * previous key is never returned for a new one, so switching devices never
 * shows the old device's findings, while a refresh of the same key keeps the
 * current data on screen.
 */
export function useResource<T>(
  key: string,
  load: (signal: AbortSignal) => Promise<T>,
  { refreshMs, version = 0 }: { refreshMs?: number; version?: number } = {},
): Resource<T> {
  const [outcome, setOutcome] = useState<Outcome<T>>();
  const [reloads, setReloads] = useState(0);
  const generation = reloads + version;

  useEffect(() => {
    const controller = new AbortController();
    load(controller.signal).then(
      (data) => setOutcome({ key, generation, data }),
      (error: unknown) => {
        if (controller.signal.aborted) return;
        setOutcome((previous) => ({
          key,
          generation,
          data: previous?.key === key ? previous.data : undefined,
          error: error instanceof Error ? error : new Error(String(error)),
        }));
      },
    );
    return () => controller.abort();
  }, [key, load, generation]);

  useEffect(() => {
    if (!refreshMs) return;
    const timer = window.setInterval(() => {
      if (document.visibilityState === 'visible') {
        setReloads((value) => value + 1);
      }
    }, refreshMs);
    return () => window.clearInterval(timer);
  }, [refreshMs]);

  const reload = useCallback(() => setReloads((value) => value + 1), []);
  const sameKey = outcome?.key === key;
  const finished = sameKey && outcome.generation === generation;
  return {
    data: sameKey ? outcome.data : undefined,
    error: finished ? outcome.error : undefined,
    loading: !finished,
    reload,
  };
}
