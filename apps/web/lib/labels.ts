import type { MatchStatus, Severity, UserRole } from '@/lib/api/client';

export const severityLabels: Record<Severity, string> = {
  critical: 'Критическая',
  high: 'Высокая',
  medium: 'Средняя',
  low: 'Низкая',
  info: 'Информация',
  unknown: 'Не оценена',
};

export const severityStyles: Record<Severity, string> = {
  critical: 'bg-red-50 text-red-700 ring-red-200',
  high: 'bg-orange-50 text-orange-700 ring-orange-200',
  medium: 'bg-amber-50 text-amber-800 ring-amber-200',
  low: 'bg-emerald-50 text-emerald-700 ring-emerald-200',
  info: 'bg-zinc-100 text-zinc-600 ring-zinc-200',
  unknown: 'bg-zinc-100 text-zinc-600 ring-zinc-200',
};

/** What the CVE tab says instead of findings when matching could not run. */
export const matchStatusText: Record<
  Exclude<MatchStatus, 'ok'>,
  { title: string; hint: string }
> = {
  no_inventory: {
    title: 'Нет данных об установленных пакетах',
    hint: 'Агент ещё не присылал снимок инвентаризации этого устройства.',
  },
  unsupported_os: {
    title: 'ОС не поддерживается',
    hint: 'Уязвимости пока проверяются только для Ubuntu и Debian.',
  },
  knowledge_base_not_ready: {
    title: 'База знаний об уязвимостях не готова',
    hint: 'Находки появятся после загрузки данных OSV. Это не значит, что уязвимостей нет.',
  },
  error: {
    title: 'Сопоставление завершилось ошибкой',
    hint: 'Находки могли устареть. Сопоставление будет повторено автоматически.',
  },
};

export const ROLE_NAMES: Record<UserRole, string> = {
  admin: 'Администратор',
  analyst: 'Аналитик',
};
