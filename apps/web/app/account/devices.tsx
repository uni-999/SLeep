import { useState } from 'react';
import {
  Check,
  Copy,
  KeyRound,
  Loader2,
  Plus,
  RotateCcw,
  ServerOff,
  ShieldOff,
} from 'lucide-react';

import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { api, type AgentTokenIssued, type Device } from '@/lib/api/client';
import { useResource } from '@/lib/api/use-resource';
import { ago, dateTime } from '@/lib/format';

import { StatusDot } from '../devices';
import { EmptyState, ErrorState, LoadingRows } from '../states';
import { errorText, Notice, PageTitle, Panel } from './panel';

const DEVICE_ID = /^[a-z0-9][a-z0-9._-]{0,62}$/;
const loadDevices = (signal: AbortSignal) => api.devices(signal);

type Confirm = { action: 'reissue' | 'revoke'; device: Device };

export function DevicesSection() {
  const devices = useResource('account-devices', loadDevices);
  const [adding, setAdding] = useState(false);
  const [issued, setIssued] = useState<AgentTokenIssued>();
  const [confirm, setConfirm] = useState<Confirm>();
  const [notice, setNotice] = useState<{ ok: boolean; text: string }>();

  function onIssued(token: AgentTokenIssued) {
    setIssued(token);
    devices.reload();
  }

  return (
    <>
      <PageTitle
        title="Устройства и агенты"
        description="Агент отправляет снимки инвентаризации с токеном устройства. Токен показывается один раз: сервер хранит только его хеш."
      />
      <Panel
        title="Устройства организации"
        description="У устройства не больше одного действующего токена: новый токен сразу отзывает прежний."
        actions={
          <Button
            size="sm"
            className="bg-[#12382e] text-white hover:bg-[#0d2a22]"
            onClick={() => setAdding(true)}
          >
            <Plus data-icon="inline-start" />
            Добавить устройство
          </Button>
        }
      >
        {notice && (
          <div className="px-5 pt-4">
            <Notice tone={notice.ok ? 'success' : 'error'}>
              {notice.text}
            </Notice>
          </div>
        )}
        {devices.error && !devices.data ? (
          <ErrorState error={devices.error} onRetry={devices.reload} />
        ) : !devices.data ? (
          <LoadingRows rows={3} />
        ) : devices.data.length === 0 ? (
          <EmptyState
            icon={ServerOff}
            title="Устройств пока нет"
            hint="Добавьте первое устройство и установите на него агента с выданным токеном."
          />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full min-w-[640px] text-sm">
              <thead>
                <tr className="border-b border-zinc-100 text-left text-xs text-zinc-500">
                  <th className="px-5 py-2.5 font-medium">Устройство</th>
                  <th className="px-3 py-2.5 font-medium">Агент</th>
                  <th className="px-3 py-2.5 font-medium">Токен</th>
                  <th className="px-5 py-2.5">
                    <span className="sr-only">Действия</span>
                  </th>
                </tr>
              </thead>
              <tbody className="divide-y divide-zinc-100">
                {devices.data.map((device) => (
                  <tr key={device.id}>
                    <td className="px-5 py-3">
                      <p className="font-medium text-zinc-900">{device.name}</p>
                      <p className="font-mono text-xs text-zinc-500">
                        {device.id}
                        {device.platform && ` · ${device.platform}`}
                      </p>
                    </td>
                    <td className="px-3 py-3 text-xs text-zinc-600">
                      <span className="flex items-center gap-2">
                        <StatusDot status={device.status} />
                        {device.last_seen_at
                          ? `на связи ${ago(device.last_seen_at)}`
                          : 'ещё не подключался'}
                      </span>
                    </td>
                    <td className="px-3 py-3">
                      {device.agent_token_created_at ? (
                        <Badge
                          variant="outline"
                          className="rounded-md border-emerald-200 bg-emerald-50 text-emerald-800"
                        >
                          <KeyRound />
                          выдан {dateTime(device.agent_token_created_at)}
                        </Badge>
                      ) : (
                        <Badge
                          variant="outline"
                          className="rounded-md border-zinc-200 text-zinc-500"
                        >
                          нет токена
                        </Badge>
                      )}
                    </td>
                    <td className="px-5 py-3 text-right whitespace-nowrap">
                      <Button
                        variant="ghost"
                        size="sm"
                        onClick={() =>
                          setConfirm({ action: 'reissue', device })
                        }
                      >
                        <RotateCcw data-icon="inline-start" />
                        {device.agent_token_created_at
                          ? 'Новый токен'
                          : 'Выдать токен'}
                      </Button>
                      {device.agent_token_created_at && (
                        <Button
                          variant="ghost"
                          size="sm"
                          className="text-red-700 hover:bg-red-50 hover:text-red-800"
                          onClick={() =>
                            setConfirm({ action: 'revoke', device })
                          }
                        >
                          <ShieldOff data-icon="inline-start" />
                          Отозвать
                        </Button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Panel>

      <AddDeviceDialog
        open={adding}
        onOpenChange={setAdding}
        onCreated={(token) => {
          setAdding(false);
          onIssued(token);
        }}
      />
      <ConfirmDialog
        confirm={confirm}
        onClose={() => setConfirm(undefined)}
        onDone={(result) => {
          setConfirm(undefined);
          if (result.token) onIssued(result.token);
          else {
            setNotice({ ok: true, text: result.text });
            devices.reload();
          }
        }}
      />
      <TokenDialog issued={issued} onClose={() => setIssued(undefined)} />
    </>
  );
}

function AddDeviceDialog({
  open,
  onOpenChange,
  onCreated,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  onCreated: (token: AgentTokenIssued) => void;
}) {
  const [id, setId] = useState('');
  const [name, setName] = useState('');
  const [role, setRole] = useState('');
  const [pending, setPending] = useState(false);
  const [error, setError] = useState<string>();

  const invalid = id.length > 0 && !DEVICE_ID.test(id);

  async function submit(event: { preventDefault: () => void }) {
    event.preventDefault();
    setPending(true);
    setError(undefined);
    try {
      const token = await api.createDevice({
        id,
        name: name.trim() || undefined,
        role: role.trim(),
      });
      setId('');
      setName('');
      setRole('');
      onCreated(token);
    } catch (caught) {
      setError(errorText(caught));
    } finally {
      setPending(false);
    }
  }

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="sm:max-w-md">
        <form onSubmit={submit} className="grid gap-4">
          <DialogHeader>
            <DialogTitle>Новое устройство</DialogTitle>
            <DialogDescription>
              После создания вы получите токен агента. Устройство появится в
              списке сразу, а уязвимости — после первого снимка.
            </DialogDescription>
          </DialogHeader>
          <div className="space-y-2">
            <Label htmlFor="device-id">Идентификатор</Label>
            <Input
              id="device-id"
              value={id}
              onChange={(event) => setId(event.target.value.toLowerCase())}
              placeholder="prod-web-02"
              aria-invalid={invalid || undefined}
              className="font-mono"
            />
            <p
              className={
                invalid ? 'text-xs text-red-700' : 'text-xs text-zinc-500'
              }
            >
              Латиница в нижнем регистре, цифры, «.», «_» и «-», до 63 символов.
            </p>
          </div>
          <div className="space-y-2">
            <Label htmlFor="device-name">Название (необязательно)</Label>
            <Input
              id="device-name"
              value={name}
              maxLength={255}
              onChange={(event) => setName(event.target.value)}
              placeholder="по умолчанию — идентификатор"
            />
          </div>
          <div className="space-y-2">
            <Label htmlFor="device-role">Назначение (необязательно)</Label>
            <Input
              id="device-role"
              value={role}
              maxLength={255}
              onChange={(event) => setRole(event.target.value)}
              placeholder="Веб-приложение"
            />
          </div>
          {error && <Notice tone="error">{error}</Notice>}
          <DialogFooter>
            <Button
              type="button"
              variant="outline"
              onClick={() => onOpenChange(false)}
            >
              Отмена
            </Button>
            <Button
              type="submit"
              disabled={!id || invalid || pending}
              className="bg-[#12382e] text-white hover:bg-[#0d2a22]"
            >
              {pending && <Loader2 className="animate-spin" />}
              Создать и выдать токен
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}

function ConfirmDialog({
  confirm,
  onClose,
  onDone,
}: {
  confirm: Confirm | undefined;
  onClose: () => void;
  onDone: (result: { token?: AgentTokenIssued; text: string }) => void;
}) {
  const [pending, setPending] = useState(false);
  const [error, setError] = useState<string>();
  const reissue = confirm?.action === 'reissue';
  const hasToken = Boolean(confirm?.device.agent_token_created_at);

  async function run() {
    if (!confirm) return;
    setPending(true);
    setError(undefined);
    try {
      if (reissue) {
        onDone({
          token: await api.reissueAgentToken(confirm.device.id),
          text: '',
        });
      } else {
        await api.revokeAgentToken(confirm.device.id);
        onDone({
          text: `Токен устройства ${confirm.device.id} отозван: агент больше не сможет отправлять снимки.`,
        });
      }
    } catch (caught) {
      setError(errorText(caught));
    } finally {
      setPending(false);
    }
  }

  return (
    <Dialog
      open={confirm !== undefined}
      onOpenChange={(open) => {
        if (!open) {
          setError(undefined);
          onClose();
        }
      }}
    >
      <DialogContent className="sm:max-w-md">
        <DialogHeader>
          <DialogTitle>
            {reissue
              ? hasToken
                ? 'Выпустить новый токен?'
                : 'Выдать токен?'
              : 'Отозвать токен?'}
          </DialogTitle>
          <DialogDescription>
            {reissue
              ? hasToken
                ? `Текущий токен ${confirm?.device.id} перестанет работать сразу. Агенту нужно будет прописать новый.`
                : `Устройство ${confirm?.device.id} получит токен для агента.`
              : `Агент ${confirm?.device.id} перестанет отправлять снимки, пока вы не выдадите новый токен. Уже найденные уязвимости останутся.`}
          </DialogDescription>
        </DialogHeader>
        {error && <Notice tone="error">{error}</Notice>}
        <DialogFooter>
          <Button variant="outline" onClick={onClose}>
            Отмена
          </Button>
          <Button
            onClick={() => void run()}
            disabled={pending}
            className={
              reissue
                ? 'bg-[#12382e] text-white hover:bg-[#0d2a22]'
                : 'bg-red-600 text-white hover:bg-red-700'
            }
          >
            {pending && <Loader2 className="animate-spin" />}
            {reissue ? 'Выпустить' : 'Отозвать'}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

function TokenDialog({
  issued,
  onClose,
}: {
  issued: AgentTokenIssued | undefined;
  onClose: () => void;
}) {
  const [copied, setCopied] = useState(false);

  async function copy() {
    if (!issued) return;
    try {
      await navigator.clipboard.writeText(issued.token);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 2000);
    } catch {
      setCopied(false);
    }
  }

  return (
    <Dialog
      open={issued !== undefined}
      onOpenChange={(open) => {
        if (!open) {
          setCopied(false);
          onClose();
        }
      }}
    >
      <DialogContent className="sm:max-w-lg">
        <DialogHeader>
          <DialogTitle>Токен агента {issued?.device_id}</DialogTitle>
          <DialogDescription>
            Скопируйте токен сейчас — он больше не будет показан. Если потеряете
            его, выпустите новый.
          </DialogDescription>
        </DialogHeader>
        <div className="flex items-center gap-2 rounded-lg bg-zinc-950 p-3">
          <code className="min-w-0 flex-1 font-mono text-xs break-all text-emerald-200">
            {issued?.token}
          </code>
          <Button
            size="icon-sm"
            variant="ghost"
            className="text-zinc-300 hover:bg-white/10 hover:text-white"
            onClick={() => void copy()}
            aria-label="Скопировать токен"
          >
            {copied ? <Check /> : <Copy />}
          </Button>
        </div>
        <p className="text-xs text-zinc-600">
          Агент отправляет его в заголовке{' '}
          <code className="font-mono">Authorization: Bearer</code>. Храните
          токен как пароль: с ним можно отправлять снимки от имени устройства.
        </p>
        <DialogFooter>
          <Button
            onClick={onClose}
            className="bg-[#12382e] text-white hover:bg-[#0d2a22]"
          >
            Готово
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
