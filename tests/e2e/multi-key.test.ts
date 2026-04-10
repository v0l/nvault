import { describe, test, expect, beforeAll, afterAll } from 'bun:test';
import { Vault, Nip49Wrapper } from '@nvault/sdk';
import { generateSecretKey } from 'nostr-tools';
import * as nip19 from 'nostr-tools/nip19';

const SERVER_URL = process.env.NVAULT_SERVER_URL || 'http://localhost:3000';

describe('E2E: Multi-key Operations', () => {
  let vault: Vault;
  let passphrase = 'multi-key-test-passphrase';
  let keys: { label: string; nsec: string }[] = [];

  beforeAll(async () => {
    vault = new Vault(SERVER_URL);
    
    keys = [
      { label: 'identity', nsec: nip19.nsecEncode(generateSecretKey()) },
      { label: 'posting', nsec: nip19.nsecEncode(generateSecretKey()) },
      { label: 'bot', nsec: nip19.nsecEncode(generateSecretKey()) },
    ];

    await vault.register(keys[0].nsec, passphrase, keys[0].label);
  });

  afterAll(async () => {
    try {
      await vault.deleteVault();
    } catch {
      // Ignore cleanup errors
    }
    vault.clearSession();
  });

  test('should add multiple keys with different labels', async () => {
    for (let i = 1; i < keys.length; i++) {
      const result = await vault.addKey(keys[i].nsec, keys[i].label, passphrase);
      expect(result.label).toBe(keys[i].label);
      expect(Nip49Wrapper.isValid(result.ncryptsec)).toBe(true);
    }
  });

  test('should list all keys', async () => {
    const allKeys = await vault.listKeys();
    expect(allKeys).toHaveLength(3);
    
    const labels = allKeys.map(k => k.label).sort();
    expect(labels).toEqual(['bot', 'identity', 'posting'].sort());
  });

  test('should decrypt each key correctly', async () => {
    const allKeys = await vault.listKeys();
    
    for (const storedKey of allKeys) {
      const decrypted = await vault.getDecryptedKey(storedKey.id, passphrase);
      const expectedKey = keys.find(k => k.label === storedKey.label);
      expect(expectedKey).toBeDefined();
      expect(decrypted).toBe(expectedKey!.nsec);
    }
  });

  test('should update key label', async () => {
    const allKeys = await vault.listKeys();
    const keyToUpdate = allKeys.find(k => k.label === 'bot');
    expect(keyToUpdate).toBeDefined();

    const updated = await vault.updateKey(keyToUpdate!.id, 'automation');
    expect(updated.label).toBe('automation');
  });

  test('should update key with new nsec', async () => {
    const allKeys = await vault.listKeys();
    const keyToUpdate = allKeys.find(k => k.label === 'posting');
    expect(keyToUpdate).toBeDefined();

    const newNsec = nip19.nsecEncode(generateSecretKey());
    const updated = await vault.updateKey(keyToUpdate!.id, undefined, newNsec, passphrase);
    
    const decrypted = await vault.getDecryptedKey(updated.id, passphrase);
    expect(decrypted).toBe(newNsec);
  });

  test('should delete a specific key', async () => {
    const allKeys = await vault.listKeys();
    const keyToDelete = allKeys.find(k => k.label === 'automation');
    expect(keyToDelete).toBeDefined();

    await vault.deleteKey(keyToDelete!.id);

    const remainingKeys = await vault.listKeys();
    expect(remainingKeys).toHaveLength(2);
  });
});
