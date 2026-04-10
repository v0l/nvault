import { describe, test, expect } from 'bun:test';
import { SSOManager, type NostrEvent } from '@nvault/sdk';

describe('SSO Manager', () => {
  test('should create SSOManager instance', () => {
    const manager = new SSOManager();
    expect(manager).toBeDefined();
  });

  test('should validate NostrEvent structure', () => {
    const event: NostrEvent = {
      created_at: Date.now(),
      kind: 1,
      tags: [],
      content: 'test content',
    };

    expect(event.created_at).toBeGreaterThan(0);
    expect(event.kind).toBe(1);
    expect(event.content).toBe('test content');
  });

  test('should handle closed popup error', async () => {
    const manager = new SSOManager();
    
    await expect(manager.getPublicKey()).rejects.toThrow('SSO popup not open');
  });

  test('should handle call with invalid state', async () => {
    const manager = new SSOManager();
    
    await expect(manager.signEvent({
      created_at: Date.now(),
      kind: 1,
      tags: [],
      content: '',
    })).rejects.toThrow('SSO popup not open');
  });
});
