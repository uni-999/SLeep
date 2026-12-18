import type { ReactNode } from 'react';
import { AlertTriangle, CheckCircle2 } from 'lucide-react';

import { cn } from '@/lib/utils';

/** A white card with a title row, as used by every account section. */
export function Panel({
  title,
  description,
  actions,
  children,
  className,
}: {
  title: string;
  description?: ReactNode;
  actions?: ReactNode;
  children: ReactNode;
  className?: string;
}) {
  return (
    <section
      className={cn(
        'overflow-hidden rounded-xl bg-white shadow-sm ring-1 ring-zinc-200',
        className,
      )}
    >
      <header className="flex flex-wrap items-start justify-between gap-3 border-b border-zinc-100 px-5 py-4">
        <div className="min-w-0">
          <h2 className="text-sm font-semibold text-zinc-950">{title}</h2>
          {description && (
            <p className="mt-1 text-xs leading-relaxed text-zinc-500">
              {description}
            </p>
          )}
        </div>
        {actions}
      </header>
      {children}
    </section>
  );
}

export function PageTitle({
  title,
  description,
}: {
  title: string;
  description: string;
}) {
  return (
    <div className="mb-5">
      <h1 className="text-xl font-semibold text-zinc-950">{title}</h1>
      <p className="mt-1 text-sm text-zinc-500">{description}</p>
    </div>
  );
}

/** The outcome of the last action: green for success, red for an error. */
export function Notice({
  tone,
  children,
}: {
  tone: 'success' | 'error';
  children: ReactNode;
}) {
  const Icon = tone === 'success' ? CheckCircle2 : AlertTriangle;
  return (
    <p
      role={tone === 'error' ? 'alert' : 'status'}
      className={cn(
        'flex items-start gap-2 rounded-lg px-3 py-2 text-xs',
        tone === 'success'
          ? 'bg-emerald-50 text-emerald-800'
          : 'bg-red-50 text-red-800',
      )}
    >
      <Icon className="mt-px size-3.5 shrink-0" />
      <span>{children}</span>
    </p>
  );
}

export function errorText(error: unknown): string {
  return error instanceof Error
    ? error.message
    : 'Не удалось выполнить действие.';
}
