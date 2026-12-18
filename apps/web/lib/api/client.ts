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
export type Account = Schemas['Account'];
export type UserRole = Schemas['UserRole'];
export type SessionInfo = Schemas['SessionInfo'];
export type OrganizationUser = Schemas['OrganizationUser'];
export type UserUpdate = Schemas['UserUpdate'];
export type DeviceCreate = Schemas['DeviceCreate'];
export type AgentTokenIssued = Schemas['AgentTokenIssued'];
export type CveQuery = NonNullable<
  paths['/v1/devices/{device_id}/cves']['get']['parameters']['query']
>;

const API_BASE = import.meta.env.VITE_API_BASE ?? '/api';

// The API takes the organization and the role from the session cookie
// (CLAUDE.md, invariant 2). Requests that change something carry this
// header: a cross-site page cannot set it, so it guards against CSRF.
const CSRF_HEADER = { 'X-SLeep-CSRF': '1' };

/** Fired when the API answers 401: the session has ended. */
export const UNAUTHORIZED_EVENT = 'sleep:unauthorized';

export class ApiError extends Error {
  readonly status: number;
  /** Seconds until a locked sign-in may be retried (HTTP 429). */
  readonly retryAfter?: number;

  constructor(status: number, message: string, retryAfter?: number) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.retryAfter = retryAfter;
  }
}

type Query = Record<string, string | number | boolean | null | undefined>;
type Method = 'GET' | 'POST' | 'PATCH' | 'DELETE';

async function request<T>(
  method: Method,
  path: string,
  {
    query = {},
    body,
    signal,
  }: { query?: Query; body?: unknown; signal?: AbortSignal } = {},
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
      method,
      credentials: 'same-origin',
      headers: {
        Accept: 'application/json',
        ...CSRF_HEADER,
        ...(body === undefined ? {} : { 'Content-Type': 'application/json' }),
      },
      body: body === undefined ? undefined : JSON.stringify(body),
      signal,
    });
  } catch (error) {
    if (signal?.aborted) throw error;
    throw new ApiError(0, 'Сервер недоступен. Проверьте подключение.');
  }
  if (!response.ok) {
    // A failed sign-in is a 401 too, but it does not end any session.
    if (response.status === 401 && path !== '/v1/auth/login') {
      window.dispatchEvent(new Event(UNAUTHORIZED_EVENT));
    }
    const retryAfter = Number(response.headers.get('Retry-After')) || undefined;
    throw new ApiError(
      response.status,
      errorMessage(response.status, await detail(response)),
      retryAfter,
    );
  }
  if (response.status === 204) return undefined as T;
  return (await response.json()) as T;
}

/** The API's own explanation, when it is a plain sentence. */
async function detail(response: Response): Promise<string | undefined> {
  try {
    const body = (await response.json()) as { detail?: unknown };
    return typeof body.detail === 'string' ? body.detail : undefined;
  } catch {
    return undefined;
  }
}

function errorMessage(status: number, reason?: string): string {
  // Russian messages written by the API (password policy, self-demotion).
  if (reason && /[а-яё]/i.test(reason)) return reason;
  if (status === 401) return 'Нужно войти заново.';
  if (status === 403) return 'Недостаточно прав.';
  if (status === 404) return 'Не найдено.';
  if (status === 409) return 'Конфликт: объект уже существует или изменён.';
  if (status === 422) return 'Проверьте введённые данные.';
  if (status === 429) return 'Слишком много попыток. Попробуйте позже.';
  if (status >= 500) return 'Ошибка на сервере. Попробуйте позже.';
  return `Запрос не выполнен (HTTP ${status}).`;
}

const segment = (value: string) => encodeURIComponent(value);
const get = <T>(path: string, signal: AbortSignal, query?: Query) =>
  request<T>('GET', path, { signal, query });

export const api = {
  devices: (signal: AbortSignal) => get<Device[]>('/v1/devices', signal),
  cves: (deviceId: string, query: CveQuery, signal: AbortSignal) =>
    get<CvePage>(`/v1/devices/${segment(deviceId)}/cves`, signal, query),
  cve: (deviceId: string, cveId: string, signal: AbortSignal) =>
    get<CveFinding>(
      `/v1/devices/${segment(deviceId)}/cves/${segment(cveId)}`,
      signal,
    ),
  events: (deviceId: string, signal: AbortSignal) =>
    get<SecurityEvent[]>(`/v1/devices/${segment(deviceId)}/events`, signal),
  knowledgeBase: (signal: AbortSignal) =>
    get<KnowledgeBaseStatus>('/v1/knowledge-base/status', signal),

  // Sign-in and the signed-in user's account.
  login: (email: string, password: string) =>
    request<Account>('POST', '/v1/auth/login', { body: { email, password } }),
  logout: () => request<void>('POST', '/v1/auth/logout'),
  account: (signal?: AbortSignal) =>
    request<Account>('GET', '/v1/account', { signal }),
  updateAccount: (displayName: string) =>
    request<Account>('PATCH', '/v1/account', {
      body: { display_name: displayName },
    }),
  changePassword: (currentPassword: string, newPassword: string) =>
    request<void>('POST', '/v1/account/password', {
      body: { current_password: currentPassword, new_password: newPassword },
    }),
  sessions: (signal: AbortSignal) =>
    get<SessionInfo[]>('/v1/account/sessions', signal),
  endSession: (sessionId: string) =>
    request<void>('DELETE', `/v1/account/sessions/${segment(sessionId)}`),

  // Administration of the organization (admin role).
  users: (signal: AbortSignal) => get<OrganizationUser[]>('/v1/users', signal),
  updateUser: (userId: string, change: UserUpdate) =>
    request<OrganizationUser>('PATCH', `/v1/users/${segment(userId)}`, {
      body: change,
    }),
  createDevice: (device: DeviceCreate) =>
    request<AgentTokenIssued>('POST', '/v1/devices', { body: device }),
  reissueAgentToken: (deviceId: string) =>
    request<AgentTokenIssued>('POST', `/v1/devices/${segment(deviceId)}/token`),
  revokeAgentToken: (deviceId: string) =>
    request<void>('DELETE', `/v1/devices/${segment(deviceId)}/token`),
};
