import { Nip49Client, CreateKeyRequest, KeyResponse, Nip49Error } from './client.js';
import { Nip49Wrapper } from './nip49.js';

export interface VaultSession {
  vaultId: string;
  passphrase: string;
  client: Nip49Client;
}

export class Vault {
  private client: Nip49Client;
  private session: VaultSession | null = null;

  constructor(baseUrl: string) {
    this.client = new Nip49Client(baseUrl);
  }

  async register(
    nsec: string,
    passphrase: string,
    label: string = 'identity'
  ): Promise<VaultSession> {
    if (!nsec.startsWith('nsec1')) {
      throw new Error('Invalid nsec format');
    }

    const ncryptsec = Nip49Wrapper.encrypt(nsec, passphrase);
    
    const keyRequest: CreateKeyRequest = {
      label,
      ncryptsec,
    };

    await this.client.createKey(keyRequest);

    this.session = {
      vaultId: '',
      passphrase,
      client: this.client,
    };

    return this.session;
  }

  async recover(passphrase: string): Promise<VaultSession> {
    const keys = await this.client.listKeys();
    
    if (keys.keys.length === 0) {
      throw new Nip49Error(404, { message: 'No keys found in vault' });
    }

    const testKey = keys.keys[0];
    try {
      Nip49Wrapper.decrypt(testKey.ncryptsec, passphrase);
    } catch {
      throw new Nip49Error(401, { message: 'Invalid passphrase' });
    }

    this.session = {
      vaultId: testKey.vaultId,
      passphrase,
      client: this.client,
    };

    return this.session;
  }

  async listKeys(passphrase?: string): Promise<KeyResponse[]> {
    const keys = await this.client.listKeys();
    
    if (passphrase || this.session?.passphrase) {
      const pwd = passphrase || this.session!.passphrase!;
      return keys.keys.map(key => ({
        ...key,
        ncryptsec: key.ncryptsec,
      }));
    }

    return keys.keys;
  }

  async getDecryptedKey(keyId: string, passphrase?: string): Promise<string> {
    const keys = await this.client.listKeys();
    const key = keys.keys.find(k => k.id === keyId);
    
    if (!key) {
      throw new Nip49Error(404, { message: 'Key not found' });
    }

    const pwd = passphrase || this.session?.passphrase;
    if (!pwd) {
      throw new Error('Passphrase required');
    }

    return Nip49Wrapper.decrypt(key.ncryptsec, pwd);
  }

  async addKey(nsec: string, label: string = 'key', passphrase?: string): Promise<KeyResponse> {
    if (!Nip49Wrapper.isValid(nsec) && !nsec.startsWith('nsec1')) {
      throw new Error('Invalid nsec format');
    }

    const pwd = passphrase || this.session?.passphrase;
    if (!pwd) {
      throw new Error('Passphrase required');
    }

    const ncryptsec = Nip49Wrapper.encrypt(nsec, pwd);
    
    return this.client.createKey({ label, ncryptsec });
  }

  async updateKey(keyId: string, label?: string, nsec?: string, passphrase?: string): Promise<KeyResponse> {
    const pwd = passphrase || this.session?.passphrase;
    
    const request: { label?: string; ncryptsec?: string } = {};
    
    if (label !== undefined) {
      request.label = label;
    }
    
    if (nsec !== undefined) {
      if (!nsec.startsWith('nsec1')) {
        throw new Error('Invalid nsec format');
      }
      if (!pwd) {
        throw new Error('Passphrase required');
      }
      request.ncryptsec = Nip49Wrapper.encrypt(nsec, pwd);
    }

    return this.client.updateKey(keyId, request);
  }

  async deleteKey(keyId: string): Promise<void> {
    await this.client.deleteKey(keyId);
  }

  async deleteVault(): Promise<void> {
    await this.client.deleteVault();
    this.session = null;
  }

  getSession(): VaultSession | null {
    return this.session;
  }

  clearSession(): void {
    this.session = null;
  }
}

export { Nip49Client, Nip49Error } from './client.js';
export { Nip49Wrapper } from './nip49.js';
