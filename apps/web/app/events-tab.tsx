import { useCallback } from 'react';
import {
  Activity,
  Network,
  PackageCheck,
  Settings2,
  TerminalSquare,
  UserRound,
} from 'lucide-react';

import { api, type SecurityEvent, type Severity } from '@/lib/api/client';
import { useResource } from '@/lib/api/use-resource';
import { cn } from '@/lib/utils';

import { EmptyState, ErrorState, LoadingRows } from './states';

const eventIcons = {
  auth: UserRound,
  process: TerminalSquare,
  network: Network,
  package: PackageCheck,
  service: Settings2,
} satisfies Record<SecurityEvent['event_type'], unknown>;

const eventTone: Record<Severity, string> = {
  critical: 'bg-red-50 text-red-700 ring-red-200',
  high: 'bg-red-50 text-red-700 ring-red-200',
  medium: 'bg-amber-50 text-amber-800 ring-amber-200',
  low: 'bg-sky-50 text-sky-700 ring-sky-200',
  info: 'bg-zinc-100 text-zinc-600 ring-zinc-200',
  unknown: 'bg-zinc-100 text-zinc-600 ring-zinc-200',
};

const time = new Intl.DateTimeFormat('ru-RU', {
  hour: '2-digit',
  minute: '2-digit',
});
const date = new Intl.DateTimeFormat('ru-RU', {
  day: '2-digit',
  month: '2-digit',
});

export function EventsTab({
  deviceId,
  version,
}: {
  deviceId: string;
  version: number;
}) {
  const load = useCallback(
    (signal: AbortSignal) => api.events(deviceId, signal),
    [deviceId],
  );
  const events = useResource(`events/${deviceId}`, load, {
    refreshMs: 30_000,
    version,
  });

  return (
    <div className="px-4 py-4 sm:px-6">
      <h2 className="text-sm font-semibold text-zinc-950">
        Активность устройства
      </h2>
      <p className="mt-1 text-xs text-zinc-500">
        Записи сгруппированы по контексту и временному окну.
      </p>
      <div className="mt-5 border-t border-zinc-200">
        {events.error && !events.data ? (
          <ErrorState error={events.error} onRetry={events.reload} />
        ) : !events.data ? (
          <LoadingRows className="px-0" />
        ) : events.data.length === 0 ? (
          <EmptyState
            icon={Activity}
            title="Событий нет"
            hint="Сбор журналов появится вместе с расследованием инцидентов."
          />
        ) : (
          events.data.map((event) => <EventRow key={event.id} event={event} />)
        )}
      </div>
    </div>
  );
}

function EventRow({ event }: { event: SecurityEvent }) {
  const Icon = eventIcons[event.event_type];
  const first = new Date(event.first_seen_at);
  const last = new Date(event.last_seen_at);
  return (
    <article className="grid grid-cols-[48px_minmax(0,1fr)] border-b border-zinc-200 py-4 sm:grid-cols-[72px_40px_minmax(0,1fr)] sm:gap-3">
      <time
        dateTime={event.last_seen_at}
        className="pt-1 text-xs font-semibold tabular-nums text-zinc-700"
      >
        {time.format(last)}
        <span className="block text-[10px] font-normal text-zinc-500">
          {date.format(last)}
        </span>
      </time>
      <span
        className={cn(
          'grid size-8 place-items-center rounded-md ring-1 ring-inset',
          eventTone[event.severity],
        )}
      >
        <Icon className="size-4" />
      </span>
      <div className="col-start-2 mt-2 min-w-0 sm:col-start-3 sm:mt-0">
        <div className="flex flex-wrap items-center gap-2">
          <h3 className="text-sm font-semibold text-zinc-950">{event.title}</h3>
          <span className="rounded bg-zinc-100 px-1.5 py-0.5 text-[10px] font-medium text-zinc-600">
            {event.record_count} записей
          </span>
        </div>
        <p className="mt-1 text-xs leading-5 text-zinc-600">{event.summary}</p>
        <div className="mt-2 flex flex-wrap gap-x-4 gap-y-1 text-[11px] text-zinc-500">
          <span>
            {time.format(first)}–{time.format(last)}
          </span>
          {event.actor && <span>{event.actor}</span>}
          <span className="font-mono">{event.id}</span>
        </div>
      </div>
    </article>
  );
}
