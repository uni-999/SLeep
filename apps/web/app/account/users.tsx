import { useState } from 'react';
import { Lock, Terminal, UsersRound } from 'lucide-react';

import { Avatar, AvatarFallback } from '@/components/ui/avatar';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import {
  NativeSelect,
  NativeSelectOption,
} from '@/components/ui/native-select';
import {
  api,
  type OrganizationUser,
  type UserRole,
  type UserUpdate,
} from '@/lib/api/client';
import { useResource } from '@/lib/api/use-resource';
import { useAccount } from '@/lib/auth';
import { ago } from '@/lib/format';
import { ROLE_NAMES } from '@/lib/labels';
import { cn } from '@/lib/utils';

import { initials } from '../header';
import { EmptyState, ErrorState, LoadingRows } from '../states';
import { errorText, Notice, PageTitle, Panel } from './panel';

const loadUsers = (signal: AbortSignal) => api.users(signal);

export function UsersSection() {
  const account = useAccount();
  const users = useResource('account-users', loadUsers);
  const [busy, setBusy] = useState<string>();
  const [notice, setNotice] = useState<{ ok: boolean; text: string }>();

  async function update(
    user: OrganizationUser,
    change: UserUpdate,
    done: string,
  ) {
    setBusy(user.id);
    setNotice(undefined);
    try {
      await api.updateUser(user.id, change);
      setNotice({ ok: true, text: done });
    } catch (error) {
      setNotice({ ok: false, text: errorText(error) });
    } finally {
      setBusy(undefined);
      users.reload();
    }
  }

  return (
    <>
      <PageTitle
        title="Пользователи"
        description="Учётные записи вашей организации. Администратор управляет устройствами, токенами и пользователями."
      />
      <div className="space-y-5">
        <Panel
          title={`Учётные записи${users.data ? ` · ${users.data.length}` : ''}`}
          description="Отключённый пользователь не может войти, его сессии завершаются сразу."
        >
          {notice && (
            <div className="px-5 pt-4">
              <Notice tone={notice.ok ? 'success' : 'error'}>
                {notice.text}
              </Notice>
            </div>
          )}
          {users.error && !users.data ? (
            <ErrorState error={users.error} onRetry={users.reload} />
          ) : !users.data ? (
            <LoadingRows rows={3} />
          ) : users.data.length === 0 ? (
            <EmptyState icon={UsersRound} title="Пользователей нет" />
          ) : (
            <ul className="divide-y divide-zinc-100">
              {users.data.map((user) => {
                const self = user.id === account.id;
                return (
                  <li
                    key={user.id}
                    className={cn(
                      'flex flex-wrap items-center gap-3 px-5 py-3.5',
                      !user.active && 'bg-zinc-50/80',
                    )}
                  >
                    <Avatar className="size-9">
                      <AvatarFallback
                        className={cn(
                          'text-xs font-semibold',
                          user.active
                            ? 'bg-emerald-100 text-emerald-900'
                            : 'bg-zinc-200 text-zinc-500',
                        )}
                      >
                        {initials(user.display_name)}
                      </AvatarFallback>
                    </Avatar>
                    <div className="min-w-0 flex-1">
                      <p className="flex flex-wrap items-center gap-2 text-sm font-medium text-zinc-900">
                        {user.display_name}
                        {self && (
                          <span className="text-xs font-normal text-zinc-500">
                            (вы)
                          </span>
                        )}
                        <UserState user={user} />
                      </p>
                      <p className="mt-0.5 truncate text-xs text-zinc-500">
                        {user.email} · вход{' '}
                        {user.last_login_at
                          ? ago(user.last_login_at)
                          : 'не выполнялся'}
                      </p>
                    </div>
                    <NativeSelect
                      size="sm"
                      aria-label={`Роль ${user.display_name}`}
                      value={user.role}
                      disabled={self || busy !== undefined}
                      onChange={(event) => {
                        const role = event.target.value as UserRole;
                        void update(
                          user,
                          { role },
                          `${user.display_name}: роль «${ROLE_NAMES[role]}».`,
                        );
                      }}
                    >
                      {(Object.keys(ROLE_NAMES) as UserRole[]).map((role) => (
                        <NativeSelectOption key={role} value={role}>
                          {ROLE_NAMES[role]}
                        </NativeSelectOption>
                      ))}
                    </NativeSelect>
                    <Button
                      variant="outline"
                      size="sm"
                      className={cn(
                        'w-28 border-zinc-200',
                        user.active &&
                          'text-red-700 hover:bg-red-50 hover:text-red-800',
                      )}
                      disabled={self || busy !== undefined}
                      onClick={() =>
                        void update(
                          user,
                          { active: !user.active },
                          user.active
                            ? `${user.display_name} отключён, его сессии завершены.`
                            : `${user.display_name} снова может входить.`,
                        )
                      }
                    >
                      {user.active ? 'Отключить' : 'Включить'}
                    </Button>
                  </li>
                );
              })}
            </ul>
          )}
        </Panel>

        <Panel
          title="Как добавить пользователя"
          description="Учётные записи создаёт администратор сервера командой — пароль показывается один раз."
        >
          <div className="space-y-2 px-5 py-4">
            <p className="flex items-center gap-2 text-xs text-zinc-600">
              <Terminal className="size-3.5" />
              На сервере SLeep, в папке с compose.yaml:
            </p>
            <pre className="overflow-x-auto rounded-md bg-zinc-950 px-3 py-2.5 font-mono text-[11px] leading-relaxed text-emerald-200">
              {`docker compose exec api python -m sleep_api.admin user create \\
  --org ${account.organization.id} --email new.analyst@company.ru \\
  --name "Новый аналитик" --role analyst

# забыли пароль — выдать новый (сессии пользователя завершатся):
docker compose exec api python -m sleep_api.admin user password \\
  --email new.analyst@company.ru`}
            </pre>
          </div>
        </Panel>
      </div>
    </>
  );
}

function UserState({ user }: { user: OrganizationUser }) {
  if (!user.active) {
    return (
      <Badge
        variant="outline"
        className="rounded-md border-zinc-300 text-zinc-500"
      >
        отключён
      </Badge>
    );
  }
  if (user.locked_until) {
    return (
      <Badge
        variant="outline"
        className="rounded-md border-amber-200 bg-amber-50 text-amber-800"
      >
        <Lock />
        заблокирован до{' '}
        {new Date(user.locked_until).toLocaleTimeString('ru-RU', {
          hour: '2-digit',
          minute: '2-digit',
        })}
      </Badge>
    );
  }
  if (!user.has_password) {
    return (
      <Badge
        variant="outline"
        className="rounded-md border-zinc-200 text-zinc-500"
      >
        пароль не задан
      </Badge>
    );
  }
  return null;
}
