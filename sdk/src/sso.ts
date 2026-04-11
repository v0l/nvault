import { encrypt as nip49Encrypt, decrypt as nip49Decrypt } from 'nostr-tools/nip49';
import { PlainKeySigner } from 'nostr-tools/signer';

export interface SSOPopupOptions {
  width?: number;
  height?: number;
  redirectUrl?: string;
  authUrl?: string;
}

export interface NostrEvent {
  id?: string;
  pubkey?: string;
  created_at: number;
  kind: number;
  tags: string[][];
  content: string;
  sig?: string;
}

export type NostrMethod = 'getPublicKey' | 'signEvent' | 'getRelays' | 'nip04' | 'nip44';

export interface VaultKey {
  id: string;
  label: string;
  ncryptsec: string;
  created_at: string;
}

export interface VaultConnection {
  provider: string;
  provider_id: string;
  display_name: string | null;
  created_at: string;
}

export interface VaultStatus {
  authenticated: boolean;
  vault_id: string | null;
}

export interface VaultApi {
  status(): Promise<VaultStatus>;
  listKeys(): Promise<VaultKey[]>;
  addKey(label: string, ncryptsec: string): Promise<VaultKey>;
  updateKey(keyId: string, label?: string, ncryptsec?: string): Promise<{ id: string; label: string; updated_at: string }>;
  deleteKey(keyId: string): Promise<void>;
  listConnections(): Promise<VaultConnection[]>;
  linkConnection(provider: string): Promise<void>;
  unlinkConnection(provider: string, providerId: string): Promise<void>;
  deleteVault(): Promise<void>;
}

export class VaultClient implements VaultApi {
  private baseUrl: string;
  private popup: Window | null = null;
  private listeners: Map<string, Set<(result: unknown) => void>> = new Map();
  private messageId = 0;
  private encryptFunc?: (nsec: Uint8Array, password: string) => string;

  constructor(baseUrl: string) {
    this.baseUrl = baseUrl;
    window.addEventListener('message', this.handleMessage.bind(this));
  }

  private async request<T>(path: string, options: RequestInit = {}): Promise<T> {
    const response = await fetch(`${this.baseUrl}${path}`, {
      ...options,
      credentials: 'include',
      headers: {
        'Content-Type': 'application/json',
        ...options.headers,
      },
    });
    
    if (!response.ok) {
      const error = await response.json().catch(() => ({ message: 'Unknown error' }));
      throw new Error(error.message || `HTTP ${response.status}`);
    }
    
    return response.json();
  }

  async status(): Promise<VaultStatus> {
    return this.request<VaultStatus>('/api/status');
  }

  async listKeys(): Promise<VaultKey[]> {
    return this.request<VaultKey[]>('/vault/keys');
  }

  async addKey(label: string, ncryptsec: string): Promise<VaultKey> {
    return this.request<VaultKey>('/vault/keys', {
      method: 'POST',
      body: JSON.stringify({ label, ncryptsec }),
    });
  }

  async updateKey(keyId: string, label?: string, ncryptsec?: string): Promise<{ id: string; label: string; updated_at: string }> {
    return this.request<{ id: string; label: string; updated_at: string }>(`/vault/keys/${keyId}`, {
      method: 'PUT',
      body: JSON.stringify({ label, ncryptsec }),
    });
  }

  async deleteKey(keyId: string): Promise<void> {
    await this.request<void>(`/vault/keys/${keyId}`, {
      method: 'DELETE',
    });
  }

  async listConnections(): Promise<VaultConnection[]> {
    return this.request<VaultConnection[]>('/connections');
  }

  async linkConnection(provider: string): Promise<void> {
    await this.request<void>(`/connections/${provider}`, {
      method: 'POST',
    });
  }

  async unlinkConnection(provider: string, providerId: string): Promise<void> {
    await this.request<void>(`/connections/${provider}/${encodeURIComponent(providerId)}`, {
      method: 'DELETE',
    });
  }

  async deleteVault(): Promise<void> {
    await this.request<void>('/vault', {
      method: 'DELETE',
    });
  }

  async login(provider: string, usePopup: boolean = true): Promise<void> {
    if (usePopup) {
      return this.openPopup({ authUrl: `${this.baseUrl}/auth/${provider}` });
    } else {
      window.location.href = `${this.baseUrl}/auth/${provider}`;
      return new Promise(() => {});
    }
  }

  async openPopup(options: SSOPopupOptions = {}): Promise<void> {
    const width = options.width ?? 500;
    const height = options.height ?? 600;
    
    const left = window.screenX + (window.innerWidth - width) / 2;
    const top = window.screenY + (window.innerHeight - height) / 2;

    const url = options.authUrl
      ? options.authUrl
      : options.redirectUrl 
        ? `${window.location.origin}/sso?redirect=${encodeURIComponent(options.redirectUrl)}`
        : `${window.location.origin}/sso`;

    this.popup = window.open(
      url,
      'nvault-auth',
      `width=${width},height=${height},left=${left},top=${top},scrollbars=yes,status=yes`
    );

    if (!this.popup) {
      throw new Error('Popup blocked by browser');
    }

    return new Promise((resolve, reject) => {
      const timeout = setTimeout(() => {
        reject(new Error('Authentication timeout'));
      }, 300000);

      let cleanup = false;

      const handlePopupClose = () => {
        if (cleanup) return;
        cleanup = true;
        clearTimeout(timeout);
        reject(new Error('Popup closed without authentication'));
      };

      this.once('auth:success', () => {
        if (cleanup) return;
        cleanup = true;
        clearTimeout(timeout);
        resolve();
      });

      this.once('auth:error', (error) => {
        if (cleanup) return;
        cleanup = true;
        clearTimeout(timeout);
        reject(error);
      });

      window.addEventListener('beforeunload', handlePopupClose);
    });
  }

  private handleMessage(event: MessageEvent): void {
    if (event.origin !== window.location.origin) {
      return;
    }

    const { type, id, result, error } = event.data;

    if (type === 'nvault:auth:success') {
      this.listeners.get('auth:success')?.forEach(l => l(result));
      this.listeners.delete('auth:success');
    } else if (type === 'nvault:auth:error') {
      this.listeners.get('auth:error')?.forEach(l => l(error));
      this.listeners.delete('auth:error');
    } else if (type === 'nvault:response' && id) {
      const listeners = this.listeners.get(id);
      if (listeners) {
        if (error) {
          listeners.forEach(l => l({ error }));
        } else {
          listeners.forEach(l => l(result));
        }
        this.listeners.delete(id);
      }
    }
  }

  private once(event: string, callback: (result: unknown) => void): void {
    if (!this.listeners.has(event)) {
      this.listeners.set(event, new Set());
    }
    this.listeners.get(event)!.add(callback);
  }

  private async call(method: NostrMethod, params: unknown[] = []): Promise<unknown> {
    if (!this.popup || this.popup.closed) {
      throw new Error('Popup not open');
    }

    const id = `nvault:${++this.messageId}`;
    const popup = this.popup;
    
    return new Promise((resolve, reject) => {
      this.once(id, (result) => {
        if (result && typeof result === 'object' && 'error' in result) {
          reject(result.error);
        } else {
          resolve(result);
        }
      });

      popup.postMessage({
        type: 'nvault:request',
        id,
        method,
        params,
      }, window.location.origin);
    });
  }

  async getPublicKey(): Promise<string> {
    return this.call('getPublicKey') as Promise<string>;
  }

  async signEvent(event: NostrEvent): Promise<NostrEvent> {
    return this.call('signEvent', [event]) as Promise<NostrEvent>;
  }

  async getRelays(): Promise<Record<string, { read: boolean; write: boolean }>> {
    return this.call('getRelays') as Promise<Record<string, { read: boolean; write: boolean }>>;
  }

  async nip04Encrypt(pubkey: string, plaintext: string): Promise<string> {
    return this.call('nip04', [pubkey, plaintext]) as Promise<string>;
  }

  async nip04Decrypt(pubkey: string, ciphertext: string): Promise<string> {
    return this.call('nip04', [pubkey, ciphertext]) as Promise<string>;
  }

  async encryptNip49(nsec: string, password: string): Promise<string> {
    const nsecBytes = new TextEncoder().encode(nsec);
    return nip49Encrypt(nsecBytes, password);
  }

  async decryptNip49(ncryptsec: string, password: string): Promise<string> {
    const nsecBytes = nip49Decrypt(ncryptsec, password);
    return new TextDecoder().decode(nsecBytes);
  }

  async signEventWithKey(event: NostrEvent, nsec: string): Promise<NostrEvent> {
    const nsecBytes = new TextEncoder().encode(nsec);
    const signer = new PlainKeySigner(nsecBytes);
    return signer.signEvent(event);
  }

  close(): void {
    this.popup?.close();
    this.popup = null;
  }
}

export function createNostrWindowInterface(baseUrl: string): void {
  const vault = new VaultClient(baseUrl);

  (window as unknown as { nostr: unknown }).nostr = {
    async getPublicKey(): Promise<string> {
      return vault.getPublicKey();
    },

    async signEvent(event: NostrEvent): Promise<NostrEvent> {
      return vault.signEvent(event);
    },

    async getRelays(): Promise<Record<string, { read: boolean; write: boolean }>> {
      return vault.getRelays();
    },

    async nip04Encrypt(pubkey: string, plaintext: string): Promise<string> {
      return vault.nip04Encrypt(pubkey, plaintext);
    },
  };

  (window as unknown as { nvault: VaultApi | null }).nvault = vault;
}
