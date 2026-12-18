import { useState } from 'react';
import {
  Building2,
  CalendarDays,
  LogIn,
  Mail,
  ShieldCheck,
} from 'lucide-react';

import { Avatar, AvatarFallback } from '@/components/ui/avatar';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { api } from '@/lib/api/client';
import { useAccount, useAuth } from '@/lib/auth';
import { ago, dateTime } from '@/lib/format';
import { ROLE_NAMES } from '@/lib/labels';

import { initials } from '../header';
import { errorText, Notice, PageTitle, Panel } from './panel';

export function ProfileSection() {
  const account = useAccount();
  const { setAccount } = useAuth();
  const [name, setName] = useState(account.display_name);
  const [pending, setPending] = useState(false);
  const [result, setResult] = useState<{ ok: boolean; text: string }>();

  const changed = name.trim() !== '' && name.trim() !== account.display_name;

  async function save(event: { preventDefault: () => void }) {
    event.preventDefault();
    setPending(true);
    setResult(undefined);
    try {
      const updated = await api.updateAccount(name.trim());
      setAccount(updated);
      setName(updated.display_name);
      setResult({ ok: true, text: 'Имя сохранено.' });
    } catch (error) {
      setResult({ ok: false, text: errorText(error) });
    } finally {
      setPending(false);
    }
  }

  return (
    <>
      <PageTitle
        title="Профиль"
        description="Как вас видят другие пользователи организации."
      />
      <div className="space-y-5">
        <section className="flex flex-wrap items-center gap-4 rounded-xl bg-white p-5 shadow-sm ring-1 ring-zinc-200">
          <Avatar className="size-14">
            <AvatarFallback className="bg-[#12382e] text-lg font-semibold text-white">
              {initials(account.display_name)}
            </AvatarFallback>
          </Avatar>
          <div className="min-w-0 flex-1">
            <p className="truncate text-lg font-semibold text-zinc-950">
              {account.display_name}
            </p>
            <p className="truncate text-sm text-zinc-500">{account.email}</p>
          </div>
          <Badge
            variant="outline"
            className="rounded-md border-emerald-200 bg-emerald-50 text-emerald-800"
          >
            <ShieldCheck />
            {ROLE_NAMES[account.role]}
          </Badge>
        </section>

        <Panel
          title="Отображаемое имя"
          description="Показывается в шапке и в списке пользователей организации."
        >
          <form onSubmit={save} className="space-y-3 px-5 py-4">
            <div className="max-w-md space-y-2">
              <Label htmlFor="display-name">Имя</Label>
              <Input
                id="display-name"
                value={name}
                maxLength={255}
                onChange={(event) => setName(event.target.value)}
                className="h-9"
              />
            </div>
            {result && (
              <Notice tone={result.ok ? 'success' : 'error'}>
                {result.text}
              </Notice>
            )}
            <Button
              type="submit"
              size="sm"
              disabled={!changed || pending}
              className="bg-[#12382e] text-white hover:bg-[#0d2a22]"
            >
              Сохранить
            </Button>
          </form>
        </Panel>

        <Panel title="Учётная запись">
          <dl className="grid gap-x-6 gap-y-4 px-5 py-4 sm:grid-cols-2">
            <Fact icon={Mail} label="E-mail (логин)" value={account.email} />
            <Fact
              icon={Building2}
              label="Организация"
              value={`${account.organization.name} · ${account.organization.id}`}
            />
            <Fact
              icon={CalendarDays}
              label="Учётная запись создана"
              value={dateTime(account.created_at)}
            />
            <Fact
              icon={LogIn}
              label="Последний вход"
              value={
                account.last_login_at
                  ? `${dateTime(account.last_login_at)} (${ago(account.last_login_at)})`
                  : '—'
              }
            />
          </dl>
          <p className="border-t border-zinc-100 px-5 py-3 text-xs text-zinc-500">
            E-mail и роль меняет администратор организации.
          </p>
        </Panel>
      </div>
    </>
  );
}

function Fact({
  icon: Icon,
  label,
  value,
}: {
  icon: typeof Mail;
  label: string;
  value: string;
}) {
  return (
    <div className="flex min-w-0 gap-3">
      <Icon className="mt-0.5 size-4 shrink-0 text-zinc-400" />
      <div className="min-w-0">
        <dt className="text-xs text-zinc-500">{label}</dt>
        <dd className="mt-0.5 truncate text-sm text-zinc-900">{value}</dd>
      </div>
    </div>
  );
}
