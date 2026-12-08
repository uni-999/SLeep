import { formatDistanceToNowStrict } from 'date-fns';
import { ru } from 'date-fns/locale';

/** "18 секунд назад", "2 часа назад"; "—" when there is no date. */
export function ago(value: string | null | undefined): string {
  if (!value) return '—';
  return formatDistanceToNowStrict(new Date(value), {
    addSuffix: true,
    locale: ru,
  });
}

/** "08.12.2026, 09:15" in the viewer's time zone. */
export function dateTime(value: string | null | undefined): string {
  if (!value) return '—';
  return new Intl.DateTimeFormat('ru-RU', {
    dateStyle: 'short',
    timeStyle: 'short',
  }).format(new Date(value));
}

export function percent(value: number | null | undefined, digits = 1): string {
  if (value === null || value === undefined) return '—';
  return `${(value * 100).toFixed(digits)}%`;
}
