export interface SSOPopupOptions {
  width?: number;
  height?: number;
  redirectUrl?: string;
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

export class SSOManager {
  private popup: Window | null = null;
  private listeners: Map<string, Set<(result: unknown) => void>> = new Map();
  private messageId = 0;

  constructor() {
    window.addEventListener('message', this.handleMessage.bind(this));
  }

  async openPopup(options: SSOPopupOptions = {}): Promise<void> {
    const width = options.width ?? 500;
    const height = options.height ?? 600;
    
    const left = window.screenX + (window.innerWidth - width) / 2;
    const top = window.screenY + (window.innerHeight - height) / 2;

    const url = options.redirectUrl 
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
      const checkClosed = setInterval(() => {
        if (this.popup?.closed) {
          clearInterval(checkClosed);
          reject(new Error('Popup closed without authentication'));
        }
      }, 500);

      const timeout = setTimeout(() => {
        clearInterval(checkClosed);
        reject(new Error('Authentication timeout'));
      }, 300000);

      this.once('auth:success', () => {
        clearInterval(checkClosed);
        clearTimeout(timeout);
        resolve();
      });

      this.once('auth:error', (error) => {
        clearInterval(checkClosed);
        clearTimeout(timeout);
        reject(error);
      });
    });
  }

  private handleMessage(event: MessageEvent): void {
    if (event.origin !== window.location.origin) {
      return;
    }

    const { type, id, result, error } = event.data;

    if (type === 'nvault:response' && id) {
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

  async call(method: NostrMethod, params: unknown[] = []): Promise<unknown> {
    if (!this.popup || this.popup.closed) {
      throw new Error('SSO popup not open');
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

  close(): void {
    this.popup?.close();
    this.popup = null;
  }
}

export function createNostrWindowInterface(baseUrl: string): void {
  const manager = new SSOManager();

  (window as unknown as { nostr: unknown }).nostr = {
    async getPublicKey(): Promise<string> {
      return manager.getPublicKey();
    },

    async signEvent(event: NostrEvent): Promise<NostrEvent> {
      return manager.signEvent(event);
    },

    async getRelays(): Promise<Record<string, { read: boolean; write: boolean }>> {
      return manager.getRelays();
    },

    async nip04Encrypt(pubkey: string, plaintext: string): Promise<string> {
      return manager.nip04Encrypt(pubkey, plaintext);
    },

    async nip04Decrypt(pubkey: string, ciphertext: string): Promise<string> {
      return manager.nip04Decrypt(pubkey, ciphertext);
    },
  };
}
