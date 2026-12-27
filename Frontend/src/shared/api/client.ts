import { config } from "@/shared/config";
import { withQuery } from "./query";
import type { Session } from "./types";

const SESSION_KEY = "city-services-session";
export const SESSION_EXPIRED_EVENT = "city-session-expired";

export function loadSession(): Session | null {
  if (typeof window === "undefined") return null;
  try {
    return JSON.parse(sessionStorage.getItem(SESSION_KEY) || "null");
  } catch {
    return null;
  }
}

let sessionVersion = 0;
let refreshInFlight: { version: number; result: Promise<Session | null> } | undefined;

export function saveSession(session: Session | null) {
  sessionVersion++;
  writeSession(session);
}

function writeSession(session: Session | null) {
  if (typeof window === "undefined") return;
  if (session) sessionStorage.setItem(SESSION_KEY, JSON.stringify(session));
  else sessionStorage.removeItem(SESSION_KEY);
}

async function refreshSession(stored: Session, version: number): Promise<Session | null> {
  const current = loadSession();
  if (!current || version !== sessionVersion) return null;
  if (current.accessToken !== stored.accessToken) return current;
  if (refreshInFlight?.version === version) return refreshInFlight.result;

  const result = (async () => {
    const response = await fetch(`${config.apiBase}${config.endpoints.refresh}`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ refresh_token: current.refreshToken, client_id: "city-web" }),
    });
    if (response.status === 401) return null;
    if (!response.ok) {
      const payload = (await response.json().catch(() => ({}))) as ApiErrorPayload;
      throw new ApiError(userErrorMessage(response.status, payload, config.endpoints.refresh), response.status, payload.code);
    }
    const next = (await response.json()) as {
      access_token: string;
      refresh_token: string;
      access_expires_at_unix: number;
    };
    if (version !== sessionVersion) return null;
    const updated = {
      ...current,
      accessToken: next.access_token,
      refreshToken: next.refresh_token,
      expiresAt: next.access_expires_at_unix,
    };
    writeSession(updated);
    return updated;
  })();
  refreshInFlight = { version, result };
  try {
    return await result;
  } finally {
    if (refreshInFlight?.result === result) refreshInFlight = undefined;
  }
}

type ApiErrorPayload = { error?: string; code?: string };

export class ApiError extends Error {
  constructor(
    message: string,
    readonly status: number,
    readonly code?: string,
  ) {
    super(message);
    this.name = "ApiError";
  }
}

// Потеря ответа на запись не доказывает откат. Ключ попытки сохраняет сама форма.
export function isUnconfirmedWrite(error: unknown): boolean {
  return error instanceof TypeError ||
    (error instanceof ApiError && [408, 502, 503, 504].includes(error.status));
}

const errorMessagesByCode: Record<string, string> = {
  ASSET_MISMATCH: "Заявка связана с другим объектом",
  INVALID_ARGUMENT: "Проверьте введённые данные",
  UNAUTHENTICATED: "Необходимо войти в систему заново",
  PERMISSION_DENIED: "Недостаточно прав для выполнения действия",
  NOT_FOUND: "Запрошенные данные не найдены",
  ALREADY_EXISTS: "Такая запись уже существует",
  INVALID_STATE: "Действие невозможно в текущем состоянии",
  UPSTREAM_TIMEOUT: "Сервис не успел ответить. Попробуйте ещё раз",
  SERVICE_UNAVAILABLE: "Сервис временно недоступен",
  COMMIT_OUTCOME_UNKNOWN: "Результат операции пока не подтверждён",
  INTERNAL_ERROR: "Произошла внутренняя ошибка. Попробуйте позже",
};

function userErrorMessage(
  status: number,
  payload: ApiErrorPayload,
  path: string,
): string {
  if (status === 401) {
    if (path === config.endpoints.login)
      return "Неверная электронная почта или пароль";
    if (path === config.endpoints.verifyEmail)
      return "Токен подтверждения недействителен или истёк";
    if (path === config.endpoints.resetPassword)
      return "Токен сброса пароля недействителен или истёк";
    return "Сессия истекла. Войдите снова";
  }
  if (payload.code && errorMessagesByCode[payload.code])
    return errorMessagesByCode[payload.code];
  if (status === 400 || status === 422) return "Проверьте введённые данные";
  if (status === 403) return "Недостаточно прав для выполнения действия";
  if (status === 404) return "Запрошенные данные не найдены";
  if (status === 409) return "Действие невозможно в текущем состоянии";
  if (status === 413) return "Файл слишком большой";
  if (status === 429) return "Слишком много запросов. Повторите попытку позже";
  if (status === 502 || status === 503) return "Сервис временно недоступен";
  if (status === 504) return "Сервис не успел ответить. Попробуйте ещё раз";
  return "Не удалось выполнить запрос. Попробуйте позже";
}

export async function api<T>(
  path: string,
  body?: unknown,
  method = "POST",
  token?: string,
  options?: { signal?: AbortSignal; idempotencyKey?: string },
): Promise<T> {
  const stored = loadSession();
  const version = sessionVersion;
  let effectiveToken =
    token && stored?.accessToken && token !== "demo"
      ? stored.accessToken
      : token;
  const query = method === "GET" || method === "DELETE";
  const url = config.apiBase + (query ? withQuery(path, body) : path);
  const send = () => fetch(url, {
    method,
    signal: options?.signal,
    headers: {
      ...(!query ? { "Content-Type": "application/json" } : {}),
      ...(effectiveToken ? { Authorization: `Bearer ${effectiveToken}` } : {}),
      ...(options?.idempotencyKey
        ? { "X-Idempotency-Key": options.idempotencyKey }
        : {}),
    },
    body: query ? undefined : JSON.stringify(body ?? {}),
  });
  let response = await send();
  if (
    response.status === 401 &&
    token && token !== "demo" &&
    stored?.refreshToken &&
    path !== config.endpoints.refresh
  ) {
    const refreshed = await refreshSession(stored, version);
    if (refreshed && version === sessionVersion) {
      effectiveToken = refreshed.accessToken;
      response = await send();
    }
  }
  const payload = (await response.json().catch(() => ({}))) as ApiErrorPayload;
  if (!response.ok) {
    if (
      response.status === 401 &&
      effectiveToken &&
      version === sessionVersion &&
      loadSession()?.accessToken === effectiveToken &&
      path !== config.endpoints.login
    ) {
      saveSession(null);
      if (typeof window !== "undefined")
        window.dispatchEvent(new Event(SESSION_EXPIRED_EVENT));
    }
    throw new ApiError(
      userErrorMessage(response.status, payload, path),
      response.status,
      payload.code,
    );
  }
  return payload as T;
}
