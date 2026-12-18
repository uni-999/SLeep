import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useState,
  type ReactNode,
} from 'react';

import {
  api,
  ApiError,
  UNAUTHORIZED_EVENT,
  type Account,
} from '@/lib/api/client';

type AuthState =
  | { status: 'loading' }
  | { status: 'signed-out' }
  | { status: 'signed-in'; account: Account }
  | { status: 'error'; error: Error };

type Auth = {
  state: AuthState;
  /** Store the account returned by sign-in or a profile change. */
  setAccount: (account: Account) => void;
  signOut: () => Promise<void>;
  retry: () => void;
};

const AuthContext = createContext<Auth | undefined>(undefined);

/**
 * Knows who is signed in. The session itself is an HttpOnly cookie the page
 * cannot read: the account comes from GET /v1/account, and any 401 from the
 * API (UNAUTHORIZED_EVENT) means the session has ended.
 */
export function AuthProvider({ children }: { children: ReactNode }) {
  const [state, setState] = useState<AuthState>({ status: 'loading' });
  const [attempt, setAttempt] = useState(0);

  useEffect(() => {
    const controller = new AbortController();
    api.account(controller.signal).then(
      (account) => setState({ status: 'signed-in', account }),
      (error: unknown) => {
        if (controller.signal.aborted) return;
        if (error instanceof ApiError && error.status === 401) {
          setState({ status: 'signed-out' });
        } else {
          setState({
            status: 'error',
            error: error instanceof Error ? error : new Error(String(error)),
          });
        }
      },
    );
    return () => controller.abort();
  }, [attempt]);

  useEffect(() => {
    const onUnauthorized = () => setState({ status: 'signed-out' });
    window.addEventListener(UNAUTHORIZED_EVENT, onUnauthorized);
    return () => window.removeEventListener(UNAUTHORIZED_EVENT, onUnauthorized);
  }, []);

  const setAccount = useCallback(
    (account: Account) => setState({ status: 'signed-in', account }),
    [],
  );
  const signOut = useCallback(async () => {
    try {
      await api.logout();
    } finally {
      setState({ status: 'signed-out' });
    }
  }, []);
  const retry = useCallback(() => {
    setState({ status: 'loading' });
    setAttempt((value) => value + 1);
  }, []);

  const value = useMemo(
    () => ({ state, setAccount, signOut, retry }),
    [state, setAccount, signOut, retry],
  );
  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth(): Auth {
  const auth = useContext(AuthContext);
  if (!auth) throw new Error('useAuth outside AuthProvider');
  return auth;
}

/** The signed-in account; only for screens rendered after sign-in. */
export function useAccount(): Account {
  const { state } = useAuth();
  if (state.status !== 'signed-in') throw new Error('Not signed in');
  return state.account;
}
