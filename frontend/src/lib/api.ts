const TOKEN_STORAGE_KEY = "cybersentinel_operator_token";

export class ApiRequestError extends Error {
  status: number;
  code: string;
  details: unknown;

  constructor(status: number, code: string, message: string, details: unknown = null) {
    super(message);
    this.status = status;
    this.code = code;
    this.details = details;
  }
}

export function bootstrapTokenFromUrlHash(): string {
  if (typeof window === "undefined") {
    return "";
  }
  const hash = window.location.hash || "";
  const match = /[#&]token=([^&]+)/.exec(hash);
  if (match && match[1]) {
    const decoded = decodeURIComponent(match[1]).trim();
    if (decoded) {
      window.sessionStorage.setItem(TOKEN_STORAGE_KEY, decoded);
      window.history.replaceState(null, "", window.location.pathname + window.location.search);
      return decoded;
    }
  }
  return window.sessionStorage.getItem(TOKEN_STORAGE_KEY) || "";
}

export function getStoredToken(): string {
  if (typeof window === "undefined") {
    return "";
  }
  return window.sessionStorage.getItem(TOKEN_STORAGE_KEY) || "";
}

export function setStoredToken(token: string): void {
  if (typeof window === "undefined") {
    return;
  }
  const clean = token.trim();
  if (clean) {
    window.sessionStorage.setItem(TOKEN_STORAGE_KEY, clean);
  } else {
    window.sessionStorage.removeItem(TOKEN_STORAGE_KEY);
  }
}

export async function apiFetch<T>(
  path: string,
  options: RequestInit & { rawText?: boolean } = {},
): Promise<T> {
  const token = getStoredToken();
  const headers = new Headers(options.headers || {});
  if (token) {
    headers.set("X-CS-Token", token);
  }
  if (options.body && !headers.has("Content-Type")) {
    headers.set("Content-Type", "application/json");
  }

  const res = await fetch(path, { ...options, headers });
  if (!res.ok) {
    let code = `HTTP_${res.status}`;
    let msg = res.statusText || `HTTP ${res.status}`;
    let details: unknown = null;
    try {
      const errBody = (await res.json()) as {
        error?: { code?: string; message?: string; details?: unknown };
      };
      if (errBody?.error) {
        code = errBody.error.code || code;
        msg = errBody.error.message || msg;
        details = errBody.error.details ?? null;
      }
    } catch {
      // keep HTTP defaults
    }
    throw new ApiRequestError(res.status, code, msg, details);
  }
  if (options.rawText) {
    return (await res.text()) as T;
  }
  return (await res.json()) as T;
}

export async function downloadAuthorizedBlob(path: string, filename: string): Promise<void> {
  const token = getStoredToken();
  const res = await fetch(path, {
    headers: token ? { "X-CS-Token": token } : {},
  });
  if (!res.ok) {
    throw new ApiRequestError(res.status, `HTTP_${res.status}`, `Download failed (${res.status})`);
  }
  const blob = await res.blob();
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}
