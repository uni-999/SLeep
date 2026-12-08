import { Activity, ChevronDown, Database } from 'lucide-react';

import { Badge } from '@/components/ui/badge';
import {
  Tooltip,
  TooltipContent,
  TooltipTrigger,
} from '@/components/ui/tooltip';
import type {
  Device,
  DeviceStatus,
  KnowledgeBaseStatus,
} from '@/lib/api/client';
import type { Resource } from '@/lib/api/use-resource';
import { ago } from '@/lib/format';
import { cn } from '@/lib/utils';

export function StatusDot({ status }: { status: DeviceStatus }) {
  return (
    <span
      title={status === 'online' ? 'На связи' : 'Не на связи'}
      className={cn(
        'size-2 shrink-0 rounded-full ring-2 ring-white',
        status === 'online' ? 'bg-emerald-500' : 'bg-zinc-400',
      )}
    />
  );
}

export function DeviceList({
  devices,
  selectedId,
  onSelect,
}: {
  devices: Device[];
  selectedId: string | undefined;
  onSelect: (id: string) => void;
}) {
  return (
    <>
      <div className="hidden space-y-1 px-2 pb-5 lg:block">
        {devices.map((item) => (
          <button
            key={item.id}
            type="button"
            onClick={() => onSelect(item.id)}
            aria-current={item.id === selectedId ? 'true' : undefined}
            className={cn(
              'flex w-full items-start gap-2.5 rounded-md px-2.5 py-2.5 text-left transition-colors',
              item.id === selectedId
                ? 'bg-white shadow-[0_1px_2px_rgb(0_0_0/6%)]'
                : 'hover:bg-white/60',
            )}
          >
            <span className="mt-1 flex">
              <StatusDot status={item.status} />
            </span>
            <span className="min-w-0 flex-1">
              <span className="block truncate text-xs font-semibold text-zinc-900">
                {item.name}
              </span>
              <span className="mt-1 block truncate text-[11px] text-zinc-500">
                {item.platform || 'Ожидает первый снимок'}
              </span>
            </span>
            {item.critical_cve_count > 0 && (
              <span
                title="Критические CVE"
                className="min-w-5 rounded bg-red-50 px-1.5 py-0.5 text-center text-[10px] font-semibold text-red-700"
              >
                {item.critical_cve_count}
              </span>
            )}
          </button>
        ))}
      </div>
      <div className="px-4 pb-4 lg:hidden">
        <label className="sr-only" htmlFor="mobile-device">
          Выбрать устройство
        </label>
        <div className="relative">
          <select
            id="mobile-device"
            value={selectedId}
            onChange={(event) => onSelect(event.target.value)}
            className="h-9 w-full appearance-none rounded-md border border-zinc-200 bg-white px-3 pr-8 text-sm font-medium outline-none focus:ring-2 focus:ring-emerald-700/20"
          >
            {devices.map((item) => (
              <option key={item.id} value={item.id}>
                {item.name}
                {item.platform ? ` · ${item.platform}` : ''}
              </option>
            ))}
          </select>
          <ChevronDown className="pointer-events-none absolute right-2.5 top-2.5 size-4 text-zinc-500" />
        </div>
      </div>
    </>
  );
}

export function DeviceCountBadge({ count }: { count: number | undefined }) {
  return (
    <Badge variant="secondary" className="rounded-md bg-white text-zinc-600">
      {count ?? '…'}
    </Badge>
  );
}

const SOURCE_NAMES: Record<string, string> = {
  'osv-ubuntu': 'OSV Ubuntu',
  'osv-debian': 'OSV Debian',
  epss: 'EPSS',
  kev: 'CISA KEV',
};

/** "N агентов на связи" and when the vulnerability knowledge base last updated. */
export function WorkspaceStatus({
  devices,
  knowledge,
}: {
  devices: Device[] | undefined;
  knowledge: Resource<KnowledgeBaseStatus>;
}) {
  const online = devices?.filter((item) => item.status === 'online').length;
  const sources = knowledge.data?.sources ?? [];
  const advisories = sources
    .filter((item) => item.source.startsWith('osv-') && item.last_success_at)
    .map((item) => item.last_success_at as string)
    .sort();
  const latest = advisories.at(-1);

  let freshness = 'Состояние базы уязвимостей загружается…';
  if (knowledge.error) freshness = 'Нет данных о базе уязвимостей';
  else if (knowledge.data && !latest)
    freshness = 'База уязвимостей не загружена';
  else if (latest) freshness = `База уязвимостей обновлена ${ago(latest)}`;

  return (
    <div className="hidden border-t border-zinc-200 px-4 py-4 lg:block">
      <div className="flex items-center gap-2 text-[11px] text-zinc-500">
        <Activity className="size-3.5 text-emerald-600" />
        {online === undefined
          ? 'Агенты: …'
          : `На связи: ${online} из ${devices?.length ?? 0}`}
      </div>
      <Tooltip>
        <TooltipTrigger
          render={
            <button
              type="button"
              aria-label={freshness}
              className="mt-2 flex items-center gap-2 text-left text-[11px] text-zinc-500"
            />
          }
        >
          <Database className="size-3.5 shrink-0" />
          {freshness}
        </TooltipTrigger>
        <TooltipContent className="space-y-1">
          {sources.length === 0
            ? 'Нет данных'
            : sources.map((item) => (
                <p key={item.source}>
                  {SOURCE_NAMES[item.source] ?? item.source}:{' '}
                  {item.last_success_at
                    ? ago(item.last_success_at)
                    : 'не загружен'}
                  {item.consecutive_failures > 0 &&
                    ` · ошибок подряд: ${item.consecutive_failures}`}
                </p>
              ))}
        </TooltipContent>
      </Tooltip>
    </div>
  );
}
