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

/** "Chrome · macOS" from a User-Agent header; the raw text when unknown. */
export function describeUserAgent(userAgent: string): string {
  if (!userAgent) return 'Неизвестное устройство';
  const browser = /Edg\//.test(userAgent)
    ? 'Edge'
    : /YaBrowser\//.test(userAgent)
      ? 'Яндекс Браузер'
      : /Firefox\//.test(userAgent)
        ? 'Firefox'
        : /Chrome\//.test(userAgent)
          ? 'Chrome'
          : /Safari\//.test(userAgent)
            ? 'Safari'
            : /curl\//.test(userAgent)
              ? 'curl'
              : undefined;
  const system = /Windows/.test(userAgent)
    ? 'Windows'
    : /iPhone|iPad/.test(userAgent)
      ? 'iOS'
      : /Mac OS X|Macintosh/.test(userAgent)
        ? 'macOS'
        : /Android/.test(userAgent)
          ? 'Android'
          : /Linux/.test(userAgent)
            ? 'Linux'
            : undefined;
  if (!browser && !system) return userAgent.slice(0, 60);
  return [browser, system].filter(Boolean).join(' · ');
}
