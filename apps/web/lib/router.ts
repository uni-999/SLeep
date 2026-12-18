import { useSyncExternalStore } from 'react';

// A minimal history router: three screens do not need a routing library.
// nginx (and Vite) serve index.html for every path, so deep links work.

const NAVIGATE_EVENT = 'sleep:navigate';

function subscribe(onChange: () => void): () => void {
  window.addEventListener('popstate', onChange);
  window.addEventListener(NAVIGATE_EVENT, onChange);
  return () => {
    window.removeEventListener('popstate', onChange);
    window.removeEventListener(NAVIGATE_EVENT, onChange);
  };
}

const currentLocation = () => window.location.pathname + window.location.search;

/** The current path with its query string, e.g. "/login?next=%2Faccount". */
export function useLocation(): string {
  return useSyncExternalStore(subscribe, currentLocation);
}

export function navigate(to: string, { replace = false } = {}): void {
  if (to === currentLocation()) return;
  if (replace) window.history.replaceState(null, '', to);
  else window.history.pushState(null, '', to);
  window.dispatchEvent(new Event(NAVIGATE_EVENT));
}

/**
 * A same-origin path to return to after sign-in; never another site.
 * Resolved by the URL parser, as the browser will: "/\\evil.example" starts
 * with one slash but means another host.
 */
export function safeNext(value: string | null): string {
  if (!value) return '/';
  try {
    const url = new URL(value, window.location.origin);
    return url.origin === window.location.origin
      ? url.pathname + url.search + url.hash
      : '/';
  } catch {
    return '/';
  }
}
