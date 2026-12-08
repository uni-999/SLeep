import type { LucideIcon } from 'lucide-react';
import { AlertTriangle, RefreshCw } from 'lucide-react';

import { Button } from '@/components/ui/button';
import { Skeleton } from '@/components/ui/skeleton';
import { ApiError } from '@/lib/api/client';
import { cn } from '@/lib/utils';

export function LoadingRows({
  rows = 4,
  className,
}: {
  rows?: number;
  className?: string;
}) {
  return (
    <div
      className={cn('space-y-3 px-4 py-4 sm:px-6', className)}
      aria-busy="true"
      aria-label="Загрузка"
    >
      {Array.from({ length: rows }, (_, index) => (
        <div key={index} className="space-y-2">
          <Skeleton className="h-3 w-32" />
          <Skeleton className="h-4 w-3/4" />
        </div>
      ))}
    </div>
  );
}

export function ErrorState({
  error,
  onRetry,
  className,
}: {
  error: Error;
  onRetry: () => void;
  className?: string;
}) {
  const message =
    error instanceof ApiError ? error.message : 'Не удалось загрузить данные.';
  return (
    <div role="alert" className={cn('px-6 py-12 text-center', className)}>
      <AlertTriangle className="mx-auto size-5 text-red-600" />
      <p className="mt-3 text-sm font-medium text-zinc-900">{message}</p>
      <Button
        variant="outline"
        size="sm"
        className="mt-4 border-zinc-200"
        onClick={onRetry}
      >
        <RefreshCw data-icon="inline-start" />
        Повторить
      </Button>
    </div>
  );
}

export function EmptyState({
  icon: Icon,
  title,
  hint,
  className,
}: {
  icon: LucideIcon;
  title: string;
  hint?: string;
  className?: string;
}) {
  return (
    <div className={cn('px-6 py-16 text-center', className)}>
      <Icon className="mx-auto size-5 text-zinc-400" />
      <p className="mt-3 text-sm font-medium text-zinc-900">{title}</p>
      {hint && <p className="mt-1 text-xs text-zinc-500">{hint}</p>}
    </div>
  );
}
