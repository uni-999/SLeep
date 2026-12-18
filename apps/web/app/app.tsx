import { useEffect } from 'react';
import { Loader2 } from 'lucide-react';

import { TooltipProvider } from '@/components/ui/tooltip';
import { AuthProvider, useAuth } from '@/lib/auth';
import { navigate, safeNext, useLocation } from '@/lib/router';

import { AccountPage } from './account/page';
import { LoginPage } from './login';
import Workspace from './page';
import { ErrorState } from './states';

export default function App() {
  return (
    <AuthProvider>
      <TooltipProvider>
        <Routes />
      </TooltipProvider>
    </AuthProvider>
  );
}

function Routes() {
  const { state, retry } = useAuth();
  const location = useLocation();
  const path = location.split('?')[0];
  const onLogin = path === '/login';
  const signedIn = state.status === 'signed-in';
  const signedOut = state.status === 'signed-out';

  // Signed out: everything leads to the sign-in page, remembering where to
  // come back. Signed in: the sign-in page leads back there.
  useEffect(() => {
    if (signedOut && !onLogin) {
      const next =
        location === '/' ? '' : `?next=${encodeURIComponent(location)}`;
      navigate(`/login${next}`, { replace: true });
    } else if (signedIn && onLogin) {
      const next = new URLSearchParams(location.split('?')[1] ?? '').get(
        'next',
      );
      navigate(safeNext(next), { replace: true });
    }
  }, [signedIn, signedOut, onLogin, location]);

  if (state.status === 'error') {
    return (
      <div className="grid min-h-screen place-items-center bg-[#f4f6f5]">
        <ErrorState error={state.error} onRetry={retry} />
      </div>
    );
  }
  if (signedOut && onLogin) return <LoginPage />;
  if (!signedIn || onLogin) {
    return (
      <div
        className="grid min-h-screen place-items-center bg-[#f4f6f5]"
        aria-busy="true"
      >
        <Loader2 className="size-5 animate-spin text-zinc-400" />
      </div>
    );
  }
  if (path === '/account' || path.startsWith('/account/')) {
    return <AccountPage section={path.split('/')[2] ?? ''} />;
  }
  return <Workspace />;
}
