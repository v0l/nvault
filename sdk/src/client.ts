export interface KeyResponse {
  id: string;
  vaultId: string;
  label: string;
  ncryptsec: string;
  createdAt: number;
  updatedAt: number;
}

export interface KeyListResponse {
  keys: KeyResponse[];
}

export interface CreateKeyRequest {
  label: string;
  ncryptsec: string;
}

export interface UpdateKeyRequest {
  label?: string;
  ncryptsec?: string;
}

export interface ConnectionResponse {
  id: string;
  vaultId: string;
  provider: string;
  providerId: string;
  displayName?: string;
  tokenExpiresAt?: number;
  createdAt: number;
}

export interface ConnectionListResponse {
  connections: ConnectionResponse[];
}

export interface StatusResponse {
  authenticated: boolean;
  vaultId?: string;
}

export interface SsoParams {
  redirectUrl?: string;
}

export class Nip49Client {
  private baseUrl: string;

  constructor(baseUrl: string) {
    this.baseUrl = baseUrl.replace(/\/$/, '');
  }

  private async request<T>(
    path: string,
    options: RequestInit = {}
  ): Promise<T> {
    const url = `${this.baseUrl}${path}`;
    
    const headers = {
      'Content-Type': 'application/json',
      ...options.headers,
    };

    const response = await fetch(url, {
      ...options,
      headers,
      credentials: 'include',
    });

    if (!response.ok) {
      const error = await response.json().catch(() => ({}));
      throw new Nip49Error(response.status, error);
    }

    return response.json();
  }

  async status(): Promise<StatusResponse> {
    return this.request('/api/status');
  }

  async createKey(request: CreateKeyRequest): Promise<KeyResponse> {
    return this.request('/vault/keys', {
      method: 'POST',
      body: JSON.stringify(request),
    });
  }

  async listKeys(): Promise<KeyListResponse> {
    return this.request('/vault/keys');
  }

  async updateKey(keyId: string, request: UpdateKeyRequest): Promise<KeyResponse> {
    return this.request(`/vault/keys/${keyId}`, {
      method: 'PUT',
      body: JSON.stringify(request),
    });
  }

  async deleteKey(keyId: string): Promise<void> {
    await this.request(`/vault/keys/${keyId}`, {
      method: 'DELETE',
    });
  }

  async deleteVault(): Promise<void> {
    await this.request('/vault', {
      method: 'DELETE',
    });
  }

  async listConnections(): Promise<ConnectionListResponse> {
    return this.request('/connections');
  }

  async linkConnection(provider: string): Promise<ConnectionResponse> {
    return this.request(`/connections/${provider}`, {
      method: 'POST',
    });
  }

  async unlinkConnection(provider: string, providerId: string): Promise<void> {
    await this.request(`/connections/${provider}/${providerId}`, {
      method: 'DELETE',
    });
  }

  getAuthUrl(provider: string): string {
    return `${this.baseUrl}/auth/${provider}`;
  }

  getSsoUrl(params?: SsoParams): string {
    const url = `${this.baseUrl}/sso`;
    const searchParams = new URLSearchParams();
    if (params?.redirectUrl) {
      searchParams.set('redirect', params.redirectUrl);
    }
    return searchParams.toString() ? `${url}?${searchParams}` : url;
  }
}

export class Nip49Error extends Error {
  constructor(
    public status: number,
    public data: unknown
  ) {
    super(`HTTP ${status}: ${JSON.stringify(data)}`);
    this.name = 'Nip49Error';
  }
}
