import { useState } from 'react';
import {
  AlertTriangle,
  Eye,
  EyeOff,
  Loader2,
  LockKeyhole,
  Radar,
  ScrollText,
  ShieldCheck,
} from 'lucide-react';

import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { api, ApiError } from '@/lib/api/client';
import { useAuth } from '@/lib/auth';

import { AppLogo } from './header';

const FEATURES = [
  {
    icon: Radar,
    title: 'Инвентаризация без удалённого доступа',
    text: 'Агент только отправляет пакеты и версии ОС — команд с сервера он не выполняет.',
  },
  {
    icon: ShieldCheck,
    title: 'CVE с доказательствами',
    text: 'Каждая находка объясняет, какая версия уязвима, чем исправить и почему она в приоритете.',
  },
  {
    icon: ScrollText,
    title: 'Объяснимый риск',
    text: 'CVSS, EPSS и каталог CISA KEV сводятся в один балл по прозрачной формуле.',
  },
];

export function LoginPage() {
  const { setAccount } = useAuth();
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [pending, setPending] = useState(false);
  const [error, setError] = useState<string>();

  async function submit(event: { preventDefault: () => void }) {
    event.preventDefault();
    setPending(true);
    setError(undefined);
    try {
      setAccount(await api.login(email, password));
    } catch (caught) {
      setError(loginError(caught));
      setPassword('');
    } finally {
      setPending(false);
    }
  }

  return (
    <div className="grid min-h-screen bg-[#f4f6f5] lg:grid-cols-[minmax(0,1fr)_minmax(0,1.1fr)]">
      <aside className="relative hidden overflow-hidden bg-[#12382e] px-12 py-10 text-white lg:flex lg:flex-col">
        <div
          aria-hidden="true"
          className="pointer-events-none absolute inset-0 opacity-[0.07] [background-image:linear-gradient(white_1px,transparent_1px),linear-gradient(90deg,white_1px,transparent_1px)] [background-size:32px_32px]"
        />
        <div
          aria-hidden="true"
          className="pointer-events-none absolute -right-32 -bottom-40 size-[28rem] rounded-full bg-emerald-400/15 blur-3xl"
        />
        <div className="relative">
          <AppLogo inverted />
        </div>
        <div className="relative my-auto max-w-md py-12">
          <p className="text-xs font-medium tracking-wide text-emerald-200/80 uppercase">
            Рабочее место аналитика SOC
          </p>
          <h1 className="mt-3 text-3xl leading-tight font-semibold text-balance">
            Уязвимости ваших серверов — с причинами и планом действий
          </h1>
          <ul className="mt-10 space-y-6">
            {FEATURES.map(({ icon: Icon, title, text }) => (
              <li key={title} className="flex gap-3.5">
                <span className="grid size-9 shrink-0 place-items-center rounded-lg bg-white/10 ring-1 ring-white/15">
                  <Icon className="size-4 text-emerald-200" />
                </span>
                <span>
                  <span className="block text-sm font-medium">{title}</span>
                  <span className="mt-1 block text-sm leading-relaxed text-emerald-50/70">
                    {text}
                  </span>
                </span>
              </li>
            ))}
          </ul>
        </div>
        <p className="relative text-xs text-emerald-50/50">
          ВКР КФУ · Сервис для выявления уязвимостей и расследования инцидентов
        </p>
      </aside>

      <main className="flex items-center justify-center px-4 py-12 sm:px-8">
        <div className="w-full max-w-sm">
          <div className="mb-8 lg:hidden">
            <AppLogo />
          </div>
          <div className="mb-7">
            <span className="mb-4 grid size-10 place-items-center rounded-lg bg-white text-[#12382e] shadow-sm ring-1 ring-zinc-200">
              <LockKeyhole className="size-5" />
            </span>
            <h2 className="text-2xl font-semibold text-zinc-950">
              Вход в SLeep
            </h2>
            <p className="mt-1.5 text-sm text-zinc-500">
              Используйте учётную запись, выданную администратором вашей
              организации.
            </p>
          </div>

          <form onSubmit={submit} className="space-y-4" noValidate>
            <div className="space-y-2">
              <Label htmlFor="login-email">E-mail</Label>
              <Input
                id="login-email"
                type="email"
                autoComplete="username"
                inputMode="email"
                required
                value={email}
                onChange={(event) => setEmail(event.target.value)}
                placeholder="analyst@company.ru"
                className="h-10 bg-white"
              />
            </div>
            <div className="space-y-2">
              <Label htmlFor="login-password">Пароль</Label>
              <div className="relative">
                <Input
                  id="login-password"
                  type={showPassword ? 'text' : 'password'}
                  autoComplete="current-password"
                  required
                  value={password}
                  onChange={(event) => setPassword(event.target.value)}
                  className="h-10 bg-white pr-10"
                />
                <button
                  type="button"
                  onClick={() => setShowPassword((value) => !value)}
                  aria-label={
                    showPassword ? 'Скрыть пароль' : 'Показать пароль'
                  }
                  className="absolute top-1/2 right-1.5 grid size-7 -translate-y-1/2 place-items-center rounded-md text-zinc-500 hover:bg-zinc-100 hover:text-zinc-900"
                >
                  {showPassword ? (
                    <EyeOff className="size-4" />
                  ) : (
                    <Eye className="size-4" />
                  )}
                </button>
              </div>
            </div>

            {error && (
              <div
                role="alert"
                className="flex gap-2 rounded-lg border border-red-200 bg-red-50 px-3 py-2.5 text-sm text-red-800"
              >
                <AlertTriangle className="mt-0.5 size-4 shrink-0" />
                {error}
              </div>
            )}

            <Button
              type="submit"
              className="h-10 w-full bg-[#12382e] text-white hover:bg-[#0d2a22]"
              disabled={pending || !email.trim() || !password}
            >
              {pending && <Loader2 className="animate-spin" />}
              Войти
            </Button>
          </form>

          <p className="mt-8 text-xs leading-relaxed text-zinc-500">
            Нет учётной записи или забыли пароль? Обратитесь к администратору:
            он создаёт учётные записи и сбрасывает пароли.
          </p>
        </div>
      </main>
    </div>
  );
}

function loginError(error: unknown): string {
  if (!(error instanceof ApiError))
    return 'Не удалось войти. Попробуйте ещё раз.';
  // A locked account answers like a wrong password, so the e-mail is not
  // revealed; the hint covers both.
  if (error.status === 401) {
    return 'Неверный e-mail или пароль. После нескольких ошибок подряд вход временно блокируется.';
  }
  if (error.status === 429) {
    const minutes = Math.max(1, Math.ceil((error.retryAfter ?? 60) / 60));
    return `Слишком много неудачных попыток с этого адреса. Повторите примерно через ${minutes} мин.`;
  }
  return error.message;
}
