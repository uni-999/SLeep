import type { LucideIcon } from 'lucide-react';
import { KeyRound, Server, UserRound, UsersRound } from 'lucide-react';

import { useAccount } from '@/lib/auth';
import { navigate } from '@/lib/router';
import { cn } from '@/lib/utils';

import { AppHeader } from '../header';
import { DevicesSection } from './devices';
import { ProfileSection } from './profile';
import { SecuritySection } from './security';
import { UsersSection } from './users';

type Section = {
  id: string;
  title: string;
  description: string;
  icon: LucideIcon;
  adminOnly?: boolean;
};

const SECTIONS: Section[] = [
  {
    id: '',
    title: 'Профиль',
    description: 'Имя, роль и организация',
    icon: UserRound,
  },
  {
    id: 'security',
    title: 'Безопасность',
    description: 'Пароль и активные сессии',
    icon: KeyRound,
  },
  {
    id: 'devices',
    title: 'Устройства и агенты',
    description: 'Регистрация и токены агентов',
    icon: Server,
    adminOnly: true,
  },
  {
    id: 'users',
    title: 'Пользователи',
    description: 'Учётные записи организации',
    icon: UsersRound,
    adminOnly: true,
  },
];

export function AccountPage({ section }: { section: string }) {
  const account = useAccount();
  const available = SECTIONS.filter(
    (item) => !item.adminOnly || account.role === 'admin',
  );
  const current = available.find((item) => item.id === section) ?? available[0];

  return (
    <div className="min-h-screen bg-[#f4f6f5] text-zinc-900">
      <AppHeader />
      <div className="mx-auto grid max-w-6xl gap-6 px-4 py-6 sm:px-6 lg:grid-cols-[240px_minmax(0,1fr)] lg:py-10">
        <aside>
          <p className="px-2 text-xs font-semibold tracking-wide text-zinc-500 uppercase">
            Личный кабинет
          </p>
          <nav
            className="mt-3 flex gap-1 overflow-x-auto lg:flex-col"
            aria-label="Разделы кабинета"
          >
            {available.map((item) => {
              const Icon = item.icon;
              const active = item.id === current.id;
              const href = item.id ? `/account/${item.id}` : '/account';
              return (
                <a
                  key={item.id}
                  href={href}
                  onClick={(event) => {
                    event.preventDefault();
                    navigate(href);
                  }}
                  aria-current={active ? 'page' : undefined}
                  className={cn(
                    'flex shrink-0 items-start gap-3 rounded-lg px-3 py-2.5 text-left transition-colors hover:bg-white',
                    active && 'bg-white shadow-sm ring-1 ring-zinc-200',
                  )}
                >
                  <Icon
                    className={cn(
                      'mt-0.5 size-4 shrink-0',
                      active ? 'text-[#12382e]' : 'text-zinc-500',
                    )}
                  />
                  <span>
                    <span className="block text-sm font-medium text-zinc-900">
                      {item.title}
                    </span>
                    <span className="hidden text-xs text-zinc-500 lg:block">
                      {item.description}
                    </span>
                  </span>
                </a>
              );
            })}
          </nav>
        </aside>

        <main className="min-w-0">
          {current.id === '' && <ProfileSection />}
          {current.id === 'security' && <SecuritySection />}
          {current.id === 'devices' && <DevicesSection />}
          {current.id === 'users' && <UsersSection />}
        </main>
      </div>
    </div>
  );
}
