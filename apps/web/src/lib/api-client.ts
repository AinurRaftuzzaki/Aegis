import type { Argon2idParams, EncryptedVaultEnvelopeV1, KdfAlgorithm } from '@aegis/shared';

const API_BASE_URL = process.env['NEXT_PUBLIC_API_URL'] ?? 'http://localhost:4000';

export class ApiError extends Error {
  constructor(
    public readonly status: number,
    public readonly code: string,
    message: string,
  ) {
    super(message);
    this.name = 'ApiError';
  }
}

async function requestJson<T>(path: string, init: RequestInit = {}): Promise<T> {
  const response = await fetch(`${API_BASE_URL}${path}`, {
    ...init,
    credentials: 'include',
    headers: {
      'content-type': 'application/json',
      ...(init.headers ?? {}),
    },
  });

  const data = (await response.json().catch(() => ({}))) as Record<string, unknown>;
  if (!response.ok) {
    const code = typeof data['error'] === 'string' ? data['error'] : 'RequestFailed';
    const message =
      typeof data['message'] === 'string' ? data['message'] : `HTTP ${response.status}`;
    throw new ApiError(response.status, code, message);
  }

  return data as T;
}

export interface KdfParamsResponse {
  kdfAlg: KdfAlgorithm;
  kdfSalt: string;
  kdfParams: Argon2idParams;
}

export interface AuthUserResponse {
  user: {
    id: string;
    email: string;
    kdfAlg?: KdfAlgorithm;
    kdfSalt?: string;
    kdfParams?: Argon2idParams;
  };
  vaultVersion?: number;
  sessionId: string;
}

export function fetchKdfParams(email: string): Promise<KdfParamsResponse> {
  return requestJson<KdfParamsResponse>('/auth/kdf-params', {
    method: 'POST',
    body: JSON.stringify({ email }),
  });
}

export function registerUser(payload: {
  email: string;
  kdfAlg: KdfAlgorithm;
  kdfSalt: string;
  kdfParams: Argon2idParams;
  kAuth: string;
  initialVault: EncryptedVaultEnvelopeV1;
}): Promise<AuthUserResponse> {
  return requestJson<AuthUserResponse>('/auth/register', {
    method: 'POST',
    body: JSON.stringify(payload),
  });
}

export function loginUser(payload: { email: string; kAuth: string }): Promise<AuthUserResponse> {
  return requestJson<AuthUserResponse>('/auth/login', {
    method: 'POST',
    body: JSON.stringify(payload),
  });
}

export function logoutUser(): Promise<{ ok: boolean }> {
  return requestJson<{ ok: boolean }>('/auth/logout', {
    method: 'POST',
    body: JSON.stringify({}),
  });
}

export function fetchMe(): Promise<AuthUserResponse> {
  return requestJson<AuthUserResponse>('/auth/me', {
    method: 'GET',
  });
}

export interface VaultResponse {
  version: number;
  envelope: EncryptedVaultEnvelopeV1;
  updatedAt: string;
}

export function fetchVault(): Promise<VaultResponse> {
  return requestJson<VaultResponse>('/vault', {
    method: 'GET',
  });
}

export function updateVault(payload: {
  expectedVersion: number;
  envelope: EncryptedVaultEnvelopeV1;
}): Promise<VaultResponse> {
  return requestJson<VaultResponse>('/vault', {
    method: 'PUT',
    body: JSON.stringify(payload),
  });
}

export interface SessionInfo {
  id: string;
  userAgent: string | null;
  ipAddress: string | null;
  createdAt: string;
  lastSeenAt: string;
  expiresAt: string;
  isCurrent: boolean;
}

export function fetchSessions(): Promise<{ sessions: SessionInfo[] }> {
  return requestJson<{ sessions: SessionInfo[] }>('/auth/sessions', {
    method: 'GET',
  });
}

export function logoutAllDevices(): Promise<{ ok: boolean; revokedCount: number }> {
  return requestJson<{ ok: boolean; revokedCount: number }>('/auth/logout-all', {
    method: 'POST',
    body: JSON.stringify({}),
  });
}

export function changeMasterPassword(payload: {
  currentKAuth: string;
  newKdfSalt: string;
  newKdfParams: Argon2idParams;
  newKAuth: string;
  expectedVaultVersion: number;
  newEncryptedVault: EncryptedVaultEnvelopeV1;
}): Promise<{ ok: boolean; vaultVersion: number; sessionId: string }> {
  return requestJson<{ ok: boolean; vaultVersion: number; sessionId: string }>(
    '/auth/change-master-password',
    {
      method: 'POST',
      body: JSON.stringify(payload),
    },
  );
}
