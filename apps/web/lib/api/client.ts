import type { components, paths } from './schema';

// Types come from the API's OpenAPI schema (pnpm gen:api), never by hand.
type Schemas = components['schemas'];
export type Device = Schemas['Device'];
export type CveFinding = Schemas['CveFinding'];
export type CvePage = Schemas['CvePage'];
export type Evidence = Schemas['Evidence'];
export type SecurityEvent = Schemas['SecurityEvent'];
export type KnowledgeBaseStatus = Schemas['KnowledgeBaseStatus'];
export type Severity = Schemas['Severity'];
export type MatchStatus = Schemas['MatchStatus'];
export type DeviceStatus = Schemas['DeviceStatus'];
export type CveQuery = NonNullable<
  paths['/v1/devices/{device_id}/cves']['get']['parameters']['query']
>;

const API_BASE = import.meta.env.VITE_API_BASE ?? '/api';

// The API still selects the tenant by a header (CLAUDE.md, invariant 2):
// the whole site stays behind basic auth until analysts sign in for real.
export const ORGANIZATION_ID =
  import.meta.env.VITE_ORGANIZATION_ID ?? 'org-demo';

export class ApiError extends Error {
  readonly status: number;

  constructor(status: number, message: string) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
  }
}

type Query = Record<string, string | number | boolean | null | undefined>;

async function request<T>(
  path: string,
  signal: AbortSignal,
  query: Query = {},
): Promise<T> {
  const url = new URL(`${API_BASE}${path}`, window.location.origin);
  for (const [name, value] of Object.entries(query)) {
    if (value !== undefined && value !== null && value !== '') {
      url.searchParams.set(name, String(value));
    }
  }
  let response: Response;
  try {
    response = await fetch(url, {
      headers: {
        Accept: 'application/json',
        'X-Organization-ID': ORGANIZATION_ID,
      },
      signal,
    });
  } catch (error) {
    if (signal.aborted) throw error;
    throw new ApiError(0, 'Сервер недоступен. Проверьте подключение.');
  }
  if (!response.ok) {
    throw new ApiError(response.status, errorMessage(response.status));
  }
  return (await response.json()) as T;
}

function errorMessage(status: number): string {
  if (status === 401) return 'Нужно войти заново.';
  if (status === 404) return 'Не найдено.';
  if (status >= 500) return 'Ошибка на сервере. Попробуйте позже.';
  return `Запрос не выполнен (HTTP ${status}).`;
}

const segment = (value: string) => encodeURIComponent(value);

export const api = {
  devices: (signal: AbortSignal) => request<Device[]>('/v1/devices', signal),
  cves: (deviceId: string, query: CveQuery, signal: AbortSignal) =>
    request<CvePage>(`/v1/devices/${segment(deviceId)}/cves`, signal, query),
  cve: (deviceId: string, cveId: string, signal: AbortSignal) =>
    request<CveFinding>(
      `/v1/devices/${segment(deviceId)}/cves/${segment(cveId)}`,
      signal,
    ),
  events: (deviceId: string, signal: AbortSignal) =>
    request<SecurityEvent[]>(`/v1/devices/${segment(deviceId)}/events`, signal),
  knowledgeBase: (signal: AbortSignal) =>
    request<KnowledgeBaseStatus>('/v1/knowledge-base/status', signal),
};
