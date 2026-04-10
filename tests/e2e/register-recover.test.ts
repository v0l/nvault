import { describe, test, expect, beforeAll, afterAll } from 'bun:test';
import { Vault, Nip49Wrapper } from '@nvault/sdk';
import { generateSecretKey } from 'nostr-tools';
import { bytesToHex, hexToBytes } from 'nostr-tools/utils';
import * as nip19 from 'nostr-tools/nip19';

const SERVER_URL = process.env.NVAULT_SERVER_URL || 'http://localhost:3000';

describe('E2E: Register and Recover', () => {
  let vault: Vault;
  let testPassphrase = 'test-passphrase-123';
  let originalNsec: string;

  beforeAll(async () => {
    vault = new Vault(SERVER_URL);
    const secKey = generateSecretKey();
    originalNsec = nip19.nsecEncode(secKey);
  });

  afterAll(async () => {
    try {
      await vault.deleteVault();
    } catch {
      // Ignore cleanup errors
    }
    vault.clearSession();
  });

  test('should register a new vault with encrypted key', async () => {
    const session = await vault.register(originalNsec, testPassphrase, 'identity');
    
    expect(session).toBeDefined();
    expect(session.passphrase).toBe(testPassphrase);
  });

  test('should list keys after registration', async () => {
    const keys = await vault.listKeys();
    
    expect(keys).toHaveLength(1);
    expect(keys[0].label).toBe('identity');
    expect(Nip49Wrapper.isValid(keys[0].ncryptsec)).toBe(true);
  });

  test('should recover vault and decrypt key correctly', async () => {
    vault.clearSession();
    
    const recoveredSession = await vault.recover(testPassphrase);
    expect(recoveredSession).toBeDefined();

    const decryptedNsec = await vault.getDecryptedKey(recoveredSession.vaultId, testPassphrase);
    expect(decryptedNsec).toBe(originalNsec);
  });

  test('should reject invalid passphrase during recovery', async () => {
    vault.clearSession();
    
    await expect(vault.recover('wrong-passphrase')).rejects.toThrow();
  });
});
