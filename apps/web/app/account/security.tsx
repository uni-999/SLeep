import { useState } from 'react';
import { Laptop, Loader2, LogOut, Smartphone } from 'lucide-react';

import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { api, type SessionInfo } from '@/lib/api/client';
import { useResource } from '@/lib/api/use-resource';
import { useAuth } from '@/lib/auth';
import { ago, dateTime, describeUserAgent } from '@/lib/format';

import { ErrorState, LoadingRows } from '../states';
import { errorText, Notice, PageTitle, Panel } from './panel';

// Mirrors auth.MIN_PASSWORD_LENGTH (a constant there, not a setting); the API
// still checks it and explains a refusal itself.
const MIN_PASSWORD_LENGTH = 12;
const loadSessions = (signal: AbortSignal) => api.sessions(signal);

export function SecuritySection() {
  return (
    <>
      <PageTitle
        title="Безопасность"
        description="Пароль для входа и устройства, на которых вы сейчас вошли."
      />
      <div className="space-y-5">
        <PasswordPanel />
        <SessionsPanel />
      </div>
    </>
  );
}

function PasswordPanel() {
  const [current, setCurrent] = useState('');
  const [next, setNext] = useState('');
  const [repeat, setRepeat] = useState('');
  const [pending, setPending] = useState(false);
  const [result, setResult] = useState<{ ok: boolean; text: string }>();

  const tooShort = next.length > 0 && next.length < MIN_PASSWORD_LENGTH;
  const mismatch = repeat.length > 0 && repeat !== next;
  const ready =
    current.length > 0 && next.length >= MIN_PASSWORD_LENGTH && repeat === next;

  async function submit(event: { preventDefault: () => void }) {
    event.preventDefault();
    setPending(true);
    setResult(undefined);
    try {
      await api.changePassword(current, next);
      setCurrent('');
      setNext('');
      setRepeat('');
      setResult({
        ok: true,
        text: 'Пароль изменён. Остальные сессии завершены — на других устройствах нужно войти заново.',
      });
    } catch (error) {
      setResult({ ok: false, text: errorText(error) });
    } finally {
      setPending(false);
    }
  }

  return (
    <Panel
      title="Смена пароля"
      description={`Не короче ${MIN_PASSWORD_LENGTH} символов. После смены все остальные сессии завершатся.`}
    >
      <form onSubmit={submit} className="space-y-4 px-5 py-4">
        {/* Lets password managers attach the new password to the account. */}
        <input type="email" autoComplete="username" hidden readOnly />
        <div className="grid max-w-2xl gap-4 sm:grid-cols-3">
          <div className="space-y-2">
            <Label htmlFor="password-current">Текущий пароль</Label>
            <Input
              id="password-current"
              type="password"
              autoComplete="current-password"
              value={current}
              onChange={(event) => setCurrent(event.target.value)}
              className="h-9"
            />
          </div>
          <div className="space-y-2">
            <Label htmlFor="password-new">Новый пароль</Label>
            <Input
              id="password-new"
              type="password"
              autoComplete="new-password"
              value={next}
              aria-invalid={tooShort || undefined}
              onChange={(event) => setNext(event.target.value)}
              className="h-9"
            />
            {tooShort && (
              <p className="text-xs text-red-700">
                Ещё {MIN_PASSWORD_LENGTH - next.length} симв.
              </p>
            )}
          </div>
          <div className="space-y-2">
            <Label htmlFor="password-repeat">Повторите новый</Label>
            <Input
              id="password-repeat"
              type="password"
              autoComplete="new-password"
              value={repeat}
              aria-invalid={mismatch || undefined}
              onChange={(event) => setRepeat(event.target.value)}
              className="h-9"
            />
            {mismatch && (
              <p className="text-xs text-red-700">Пароли не совпадают</p>
            )}
          </div>
        </div>
        {result && (
          <Notice tone={result.ok ? 'success' : 'error'}>{result.text}</Notice>
        )}
        <Button
          type="submit"
          size="sm"
          disabled={!ready || pending}
          className="bg-[#12382e] text-white hover:bg-[#0d2a22]"
        >
          {pending && <Loader2 className="animate-spin" />}
          Сменить пароль
        </Button>
      </form>
    </Panel>
  );
}

function SessionsPanel() {
  const { signOut } = useAuth();
  const sessions = useResource('sessions', loadSessions);
  const [busy, setBusy] = useState<string>();
  const [error, setError] = useState<string>();

  const list = sessions.data ?? [];
  const others = list.filter((item) => !item.current);

  async function end(items: SessionInfo[]) {
    setError(undefined);
    setBusy(items.length === 1 ? items[0].id : 'others');
    try {
      for (const item of items) await api.endSession(item.id);
    } catch (caught) {
      setError(errorText(caught));
    } finally {
      setBusy(undefined);
      sessions.reload();
    }
  }

  return (
    <Panel
      title="Активные сессии"
      description="Сессия завершается сама после долгого бездействия или в указанный срок."
      actions={
        others.length > 0 && (
          <Button
            variant="outline"
            size="sm"
            className="border-zinc-200"
            disabled={busy !== undefined}
            onClick={() => void end(others)}
          >
            Завершить остальные ({others.length})
          </Button>
        )
      }
    >
      {error && (
        <div className="px-5 pt-4">
          <Notice tone="error">{error}</Notice>
        </div>
      )}
      {sessions.error && !sessions.data ? (
        <ErrorState error={sessions.error} onRetry={sessions.reload} />
      ) : !sessions.data ? (
        <LoadingRows rows={2} />
      ) : (
        <ul className="divide-y divide-zinc-100">
          {list.map((item) => {
            const Icon = /iPhone|Android/.test(item.user_agent)
              ? Smartphone
              : Laptop;
            return (
              <li
                key={item.id}
                className="flex flex-wrap items-center gap-3 px-5 py-3.5"
              >
                <span className="grid size-9 shrink-0 place-items-center rounded-lg bg-zinc-100 text-zinc-600">
                  <Icon className="size-4" />
                </span>
                <div className="min-w-0 flex-1">
                  <p className="flex flex-wrap items-center gap-2 text-sm font-medium text-zinc-900">
                    {describeUserAgent(item.user_agent)}
                    {item.current && (
                      <Badge className="rounded-md bg-emerald-50 text-emerald-800 hover:bg-emerald-50">
                        Эта сессия
                      </Badge>
                    )}
                  </p>
                  <p className="mt-0.5 text-xs text-zinc-500">
                    {item.ip_address || 'адрес неизвестен'} · вход{' '}
                    {dateTime(item.created_at)} · активность{' '}
                    {ago(item.last_seen_at)} · действует до{' '}
                    {dateTime(item.expires_at)}
                  </p>
                </div>
                {item.current ? (
                  <Button
                    variant="ghost"
                    size="sm"
                    className="text-zinc-600"
                    onClick={() => void signOut()}
                  >
                    <LogOut data-icon="inline-start" />
                    Выйти
                  </Button>
                ) : (
                  <Button
                    variant="ghost"
                    size="sm"
                    className="text-red-700 hover:bg-red-50 hover:text-red-800"
                    disabled={busy !== undefined}
                    onClick={() => void end([item])}
                  >
                    {busy === item.id && <Loader2 className="animate-spin" />}
                    Завершить
                  </Button>
                )}
              </li>
            );
          })}
        </ul>
      )}
    </Panel>
  );
}
