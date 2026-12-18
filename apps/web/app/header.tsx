import type { ReactNode } from 'react';
import {
  ChevronDown,
  LayoutGrid,
  LogOut,
  Shield,
  UserRound,
} from 'lucide-react';

import { Avatar, AvatarFallback } from '@/components/ui/avatar';
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuGroup,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu';
import { useAccount, useAuth } from '@/lib/auth';
import { ROLE_NAMES } from '@/lib/labels';
import { navigate, useLocation } from '@/lib/router';
import { cn } from '@/lib/utils';

/** The bar above every signed-in screen; `actions` go left of the user menu. */
export function AppHeader({ actions }: { actions?: ReactNode }) {
  const path = useLocation().split('?')[0];
  return (
    <header className="sticky top-0 z-30 flex h-14 items-center justify-between gap-3 border-b border-zinc-200 bg-white px-4 sm:px-6">
      <div className="flex min-w-0 items-center gap-6">
        <AppLogo />
        <nav className="hidden items-center gap-1 sm:flex" aria-label="Разделы">
          <NavLink to="/" active={!path.startsWith('/account')}>
            <LayoutGrid className="size-4" />
            Устройства
          </NavLink>
          <NavLink to="/account" active={path.startsWith('/account')}>
            <UserRound className="size-4" />
            Кабинет
          </NavLink>
        </nav>
      </div>
      <div className="flex items-center gap-2">
        {actions}
        <UserMenu />
      </div>
    </header>
  );
}

function NavLink({
  to,
  active,
  children,
}: {
  to: string;
  active: boolean;
  children: ReactNode;
}) {
  return (
    <a
      href={to}
      onClick={(event) => {
        if (event.metaKey || event.ctrlKey || event.shiftKey) return;
        event.preventDefault();
        navigate(to);
      }}
      aria-current={active ? 'page' : undefined}
      className={cn(
        'flex h-8 items-center gap-1.5 rounded-md px-2.5 text-sm font-medium text-zinc-600 transition-colors hover:bg-zinc-100 hover:text-zinc-950',
        active && 'bg-zinc-100 text-zinc-950',
      )}
    >
      {children}
    </a>
  );
}

export function initials(name: string): string {
  const parts = name.trim().split(/\s+/).filter(Boolean);
  const letters =
    parts.length > 1 ? parts[0][0] + parts[1][0] : name.slice(0, 2);
  return letters.toUpperCase();
}

function UserMenu() {
  const account = useAccount();
  const { signOut } = useAuth();
  return (
    <DropdownMenu>
      <DropdownMenuTrigger
        render={
          <button
            type="button"
            aria-label="Меню пользователя"
            className="flex items-center gap-2 rounded-lg py-1 pr-1.5 pl-1 text-left outline-none hover:bg-zinc-100 focus-visible:ring-3 focus-visible:ring-ring/50"
          />
        }
      >
        <Avatar className="size-7">
          <AvatarFallback className="bg-[#12382e] text-[11px] font-semibold text-white">
            {initials(account.display_name)}
          </AvatarFallback>
        </Avatar>
        <span className="hidden max-w-40 md:block">
          <span className="block truncate text-xs font-medium leading-tight text-zinc-900">
            {account.display_name}
          </span>
          <span className="block truncate text-[10px] leading-tight text-zinc-500">
            {account.organization.name}
          </span>
        </span>
        <ChevronDown className="size-3.5 text-zinc-500" />
      </DropdownMenuTrigger>
      <DropdownMenuContent align="end" className="w-60">
        <DropdownMenuGroup>
          <DropdownMenuLabel className="px-1.5 py-1.5">
            <p className="truncate text-sm font-medium text-zinc-900">
              {account.display_name}
            </p>
            <p className="truncate text-xs font-normal text-zinc-500">
              {account.email}
            </p>
            <p className="mt-1 text-[11px] font-normal text-zinc-500">
              {ROLE_NAMES[account.role]} · {account.organization.name}
            </p>
          </DropdownMenuLabel>
        </DropdownMenuGroup>
        <DropdownMenuSeparator />
        <DropdownMenuItem onClick={() => navigate('/')}>
          <LayoutGrid />
          Устройства
        </DropdownMenuItem>
        <DropdownMenuItem onClick={() => navigate('/account')}>
          <UserRound />
          Личный кабинет
        </DropdownMenuItem>
        <DropdownMenuSeparator />
        <DropdownMenuItem variant="destructive" onClick={() => void signOut()}>
          <LogOut />
          Выйти
        </DropdownMenuItem>
      </DropdownMenuContent>
    </DropdownMenu>
  );
}

export function AppLogo({ inverted = false }: { inverted?: boolean }) {
  return (
    <a
      href="/"
      onClick={(event) => {
        event.preventDefault();
        navigate('/');
      }}
      className="flex items-center gap-2.5"
    >
      <span
        className={cn(
          'grid size-8 place-items-center rounded-md',
          inverted
            ? 'bg-white/10 text-white ring-1 ring-white/20'
            : 'bg-[#12382e] text-white',
        )}
      >
        <Shield className="size-4" strokeWidth={2.25} />
      </span>
      <span>
        <span
          className={cn(
            'block text-sm font-semibold leading-none',
            inverted ? 'text-white' : 'text-zinc-950',
          )}
        >
          SLeep
        </span>
        <span
          className={cn(
            'mt-1 block text-[10px] leading-none',
            inverted ? 'text-emerald-100/70' : 'text-zinc-500',
          )}
        >
          Security posture
        </span>
      </span>
    </a>
  );
}
