import { describe, test, expect } from 'bun:test';
import { Nip49Wrapper } from '@nvault/sdk';
import { generateSecretKey } from 'nostr-tools';
import { bytesToHex } from 'nostr-tools/utils';

describe('Nip49Wrapper', () => {
  test('should encrypt and decrypt nsec correctly', () => {
    const nsec = bytesToHex(generateSecretKey());
    const passphrase = 'test-passphrase';

    const encrypted = Nip49Wrapper.encrypt(nsec, passphrase);
    expect(encrypted).toMatch(/^ncryptsec/);

    const decrypted = Nip49Wrapper.decrypt(encrypted, passphrase);
    expect(decrypted).toBe(nsec);
  });

  test('should use default logN of 18', () => {
    const nsec = bytesToHex(generateSecretKey());
    const passphrase = 'test';
    const encrypted = Nip49Wrapper.encrypt(nsec, passphrase);
    
    const parsed = Nip49Wrapper.parse(encrypted);
    expect(parsed?.logN).toBe(18);
  });

  test('should respect custom logN parameter', () => {
    const nsec = bytesToHex(generateSecretKey());
    const passphrase = 'test';
    const encrypted = Nip49Wrapper.encrypt(nsec, passphrase, 16);
    
    const parsed = Nip49Wrapper.parse(encrypted);
    expect(parsed?.logN).toBe(16);
  });

  test('should parse ncryptsec format correctly', () => {
    const nsec = bytesToHex(generateSecretKey());
    const passphrase = 'test';
    const encrypted = Nip49Wrapper.encrypt(nsec, passphrase);

    const parsed = Nip49Wrapper.parse(encrypted);
    expect(parsed).toBeDefined();
    expect(parsed?.logN).toBe(18);
    expect(parsed?.salt).toBeDefined();
  });

  test('should validate valid ncryptsec', () => {
    const nsec = bytesToHex(generateSecretKey());
    const encrypted = Nip49Wrapper.encrypt(nsec, 'test');
    
    expect(Nip49Wrapper.isValid(encrypted)).toBe(true);
  });

  test('should reject invalid ncryptsec', () => {
    expect(Nip49Wrapper.isValid('invalid')).toBe(false);
    expect(Nip49Wrapper.isValid('nsec1...')).toBe(false);
    expect(Nip49Wrapper.isValid('')).toBe(false);
  });

  test('should fail decryption with wrong passphrase', () => {
    const nsec = bytesToHex(generateSecretKey());
    const encrypted = Nip49Wrapper.encrypt(nsec, 'correct-passphrase');

    expect(() => Nip49Wrapper.decrypt(encrypted, 'wrong-passphrase')).toThrow();
  });
});
