import * as nip49 from 'nostr-tools/nip49';
import { bytesToHex, hexToBytes } from 'nostr-tools/utils';
import { bech32 } from '@scure/base';
import * as nip19 from 'nostr-tools/nip19';

export interface DecryptionOptions {
  logN?: number;
}

export interface Nip49Metadata {
  logN: number;
  salt: string;
}

export class Nip49Wrapper {
  static decrypt(ncryptsec: string, passphrase: string): string {
    const bytes = nip49.decrypt(ncryptsec, passphrase);
    return bytesToHex(bytes);
  }

  static encrypt(nsec: string, passphrase: string, logN: number = 18): string {
    let bytes: Uint8Array;
    
    if (nsec.startsWith('nsec1')) {
      const decoded = nip19.decode(nsec);
      bytes = decoded.data as Uint8Array;
    } else {
      bytes = hexToBytes(nsec);
    }
    
    return nip49.encrypt(bytes, passphrase, logN);
  }

  static parse(ncryptsec: string): Nip49Metadata | null {
    try {
      if (!ncryptsec.startsWith('ncryptsec1')) {
        return null;
      }

      const decoded = bech32.decodeToBytes(ncryptsec);
      
      if (decoded.bytes.length < 2) {
        return null;
      }

      const logN = decoded.bytes[1];
      const salt = bytesToHex(decoded.bytes.slice(2, 10));

      return { logN, salt };
    } catch {
      return null;
    }
  }

  static isValid(ncryptsec: string): boolean {
    if (!ncryptsec.startsWith('ncryptsec1')) {
      return false;
    }
    
    try {
      const decoded = bech32.decodeToBytes(ncryptsec);
      return decoded.bytes.length >= 2;
    } catch {
      return false;
    }
  }
}
