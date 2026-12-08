import { useState } from 'react';
import {
  Activity,
  Clock3,
  Globe2,
  RefreshCw,
  Server,
  ServerOff,
  Shield,
  ShieldAlert,
} from 'lucide-react';

import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs';
import { TooltipProvider } from '@/components/ui/tooltip';
import { api, ORGANIZATION_ID, type Device } from '@/lib/api/client';
import { useResource } from '@/lib/api/use-resource';
import { ago } from '@/lib/format';
import { cn } from '@/lib/utils';

import { CveTab } from './cve-tab';
import {
  DeviceCountBadge,
  DeviceList,
  StatusDot,
  WorkspaceStatus,
} from './devices';
import { EventsTab } from './events-tab';
import { EmptyState, ErrorState, LoadingRows } from './states';

// Module-level loaders are stable, so useResource does not refetch on render.
const loadDevices = (signal: AbortSignal) => api.devices(signal);
const loadKnowledgeBase = (signal: AbortSignal) => api.knowledgeBase(signal);

export default function Home() {
  // One "refresh" bumps every resource on the screen.
  const [version, setVersion] = useState(0);
  const devices = useResource('devices', loadDevices, {
    refreshMs: 30_000,
    version,
  });
  const knowledge = useResource('knowledge-base', loadKnowledgeBase, {
    refreshMs: 60_000,
    version,
  });
  const [selectedId, setSelectedId] = useState<string>();

  const list = devices.data ?? [];
  // Until the analyst picks one, show the riskiest device.
  const device = list.find((item) => item.id === selectedId) ?? riskiest(list);
  const refreshing = devices.loading || knowledge.loading;

  return (
    <TooltipProvider>
      <div className="min-h-screen bg-[#f4f6f5] text-zinc-900">
        <header className="sticky top-0 z-30 flex h-14 items-center justify-between border-b border-zinc-200 bg-white px-4 sm:px-6">
          <AppLogo />
          <div className="flex items-center gap-2">
            <Badge
              variant="outline"
              className="hidden rounded-md border-zinc-200 text-zinc-600 sm:flex"
            >
              {ORGANIZATION_ID}
            </Badge>
            <Button
              variant="outline"
              size="sm"
              className="border-zinc-200"
              onClick={() => setVersion((value) => value + 1)}
              disabled={refreshing}
            >
              <RefreshCw
                data-icon="inline-start"
                className={cn(refreshing && 'animate-spin')}
              />
              Обновить
            </Button>
          </div>
        </header>

        <div className="mx-auto grid min-h-[calc(100vh-56px)] max-w-[1600px] grid-cols-1 lg:grid-cols-[232px_minmax(0,1fr)]">
          <aside className="border-b border-zinc-200 bg-[#eef1ef] lg:border-b-0 lg:border-r">
            <div className="flex items-center justify-between px-4 pb-2 pt-4">
              <p className="text-xs font-semibold text-zinc-700">Устройства</p>
              <DeviceCountBadge count={devices.data?.length} />
            </div>
            {devices.data && (
              <DeviceList
                devices={list}
                selectedId={device?.id}
                onSelect={setSelectedId}
              />
            )}
            <WorkspaceStatus devices={devices.data} knowledge={knowledge} />
          </aside>

          <main className="min-w-0 bg-white">
            {devices.error && !devices.data ? (
              <ErrorState error={devices.error} onRetry={devices.reload} />
            ) : !devices.data ? (
              <LoadingRows rows={6} className="py-8" />
            ) : !device ? (
              <EmptyState
                icon={ServerOff}
                title="Устройств пока нет"
                hint="Зарегистрируйте устройство командой sleep_api.admin device create и установите на него агента."
                className="py-24"
              />
            ) : (
              <DeviceView key={device.id} device={device} version={version} />
            )}
          </main>
        </div>
      </div>
    </TooltipProvider>
  );
}

function riskiest(devices: Device[]): Device | undefined {
  return devices.reduce<Device | undefined>(
    (best, item) => (!best || item.risk_score > best.risk_score ? item : best),
    undefined,
  );
}

function DeviceView({ device, version }: { device: Device; version: number }) {
  // Without a successful match there is no "0 vulnerabilities" (decision 9).
  const checked = device.match_status === 'ok';
  const [activeTab, setActiveTab] = useState('cve');
  return (
    <>
      <section className="border-b border-zinc-200 px-4 py-5 sm:px-6">
        <div className="min-w-0">
          <div className="flex flex-wrap items-center gap-2">
            <StatusDot status={device.status} />
            <h1 className="text-xl font-semibold text-zinc-950">
              {device.name}
            </h1>
            {device.platform && (
              <Badge
                variant="outline"
                className="rounded-md border-zinc-200 text-zinc-600"
              >
                {device.platform}
              </Badge>
            )}
          </div>
          <div className="mt-2 flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-zinc-500">
            {device.role && (
              <span className="flex items-center gap-1.5">
                <Server className="size-3.5" />
                {device.role}
              </span>
            )}
            {device.address && (
              <span className="flex items-center gap-1.5">
                <Globe2 className="size-3.5" />
                {device.address}
              </span>
            )}
            <span className="flex items-center gap-1.5">
              <Clock3 className="size-3.5" />
              {device.last_seen_at
                ? `на связи ${ago(device.last_seen_at)}`
                : 'агент ещё не подключался'}
            </span>
          </div>
        </div>
        <div className="mt-5 grid grid-cols-2 divide-x divide-zinc-200 border-y border-zinc-200 sm:grid-cols-4">
          <Metric
            label="Риск устройства"
            value={
              checked || device.cve_count > 0
                ? `${device.risk_score} / 100`
                : '—'
            }
            hint={
              device.risk_finding
                ? `определяет ${device.risk_finding}`
                : checked
                  ? undefined
                  : 'уязвимости не проверены'
            }
            tone={device.risk_score >= 70 ? 'text-red-700' : undefined}
          />
          <Metric
            label="Активные CVE"
            value={
              checked || device.cve_count > 0 ? String(device.cve_count) : '—'
            }
          />
          <Metric
            label="Критические"
            value={
              checked || device.cve_count > 0
                ? String(device.critical_cve_count)
                : '—'
            }
            tone={device.critical_cve_count > 0 ? 'text-red-700' : undefined}
          />
          <Metric
            label="Последний снимок"
            value={device.last_snapshot_at ? ago(device.last_snapshot_at) : '—'}
          />
        </div>
      </section>

      <Tabs
        value={activeTab}
        onValueChange={(value) => setActiveTab(value as string)}
        className="gap-0"
      >
        <div className="border-b border-zinc-200 px-4 sm:px-6">
          <TabsList variant="line" className="h-11 gap-5">
            <TabsTrigger value="cve" className="h-11 px-0">
              <ShieldAlert />
              CVE{' '}
              <span
                className={cn(
                  'ml-1 rounded px-1.5 py-0.5 text-[10px]',
                  device.cve_count > 0
                    ? 'bg-red-50 text-red-700'
                    : 'bg-zinc-100 text-zinc-600',
                )}
              >
                {checked || device.cve_count > 0 ? device.cve_count : '—'}
              </span>
            </TabsTrigger>
            <TabsTrigger value="events" className="h-11 px-0">
              <Activity />
              Events
            </TabsTrigger>
          </TabsList>
        </div>
        <TabsContent value="cve" className="m-0">
          <CveTab device={device} version={version} />
        </TabsContent>
        <TabsContent value="events" className="m-0">
          <EventsTab deviceId={device.id} version={version} />
        </TabsContent>
      </Tabs>
    </>
  );
}

function Metric({
  label,
  value,
  hint,
  tone,
}: {
  label: string;
  value: string;
  hint?: string;
  tone?: string;
}) {
  return (
    <div className="min-w-0 px-4 py-3 first:pl-0 sm:px-6">
      <p className="text-[11px] font-medium text-zinc-500">{label}</p>
      <p
        className={cn(
          'mt-1 truncate text-lg font-semibold tabular-nums text-zinc-950',
          tone,
        )}
      >
        {value}
      </p>
      {hint && (
        <p className="truncate font-mono text-[10px] text-zinc-500">{hint}</p>
      )}
    </div>
  );
}

function AppLogo() {
  return (
    <div className="flex items-center gap-2.5">
      <span className="grid size-8 place-items-center rounded-md bg-[#12382e] text-white">
        <Shield className="size-4" strokeWidth={2.25} />
      </span>
      <div>
        <p className="text-sm font-semibold leading-none text-zinc-950">
          SLeep
        </p>
        <p className="mt-1 text-[10px] leading-none text-zinc-500">
          Security posture
        </p>
      </div>
    </div>
  );
}
