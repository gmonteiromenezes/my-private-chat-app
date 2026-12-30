import { TestBed } from '@angular/core/testing';

import { MPC_OLM_PLUGIN } from './mpc-olm';
import type { MpcOlmPlugin, OlmRoundtripResult } from './mpc-olm.definitions';
import { OlmDebugService, sanitizeOlmResult } from './olm-debug.service';

describe('OlmDebugService', () => {
  let plugin: jasmine.SpyObj<MpcOlmPlugin>;

  beforeEach(() => {
    plugin = jasmine.createSpyObj<MpcOlmPlugin>('MpcOlmPlugin', ['runLocalRoundtrip']);
    TestBed.configureTestingModule({
      providers: [{ provide: MPC_OLM_PLUGIN, useValue: plugin }, OlmDebugService],
    });
  });

  it('returns sanitized stats from the native plugin', async () => {
    const native: OlmRoundtripResult = {
      ok: true,
      durationMs: 12.7,
      messagesRoundtripped: 6,
      accountsCreated: 2,
      oneTimeKeys: 10,
      fallbackKeys: 2,
      persisted: true,
    };
    plugin.runLocalRoundtrip.and.resolveTo(native);

    const result = await TestBed.inject(OlmDebugService).runRoundtrip();

    expect(result).toEqual({
      ok: true,
      durationMs: 12,
      messagesRoundtripped: 6,
      accountsCreated: 2,
      oneTimeKeys: 10,
      fallbackKeys: 2,
      persisted: true,
      errorCode: undefined,
    });
  });

  it('maps plugin rejection to unavailable without leaking the cause', async () => {
    plugin.runLocalRoundtrip.and.rejectWith(new Error('should-not-surface'));

    const result = await TestBed.inject(OlmDebugService).runRoundtrip();

    expect(result.ok).toBeFalse();
    expect(result.errorCode).toBe('unavailable');
    expect(JSON.stringify(result)).not.toContain('should-not-surface');
  });
});

describe('sanitizeOlmResult', () => {
  it('drops unknown error codes so pickles cannot reach the UI', () => {
    const result = sanitizeOlmResult({
      ok: false,
      durationMs: -1,
      messagesRoundtripped: Number.NaN,
      accountsCreated: 2,
      oneTimeKeys: 1,
      fallbackKeys: 1,
      persisted: false,
      errorCode: 'PICKLE_PAYLOAD_SHOULD_NOT_APPEAR',
    });

    expect(result.errorCode).toBe('native_failed');
    expect(result.durationMs).toBe(0);
    expect(result.messagesRoundtripped).toBe(0);
    expect(result.ok).toBeFalse();
  });

  it('keeps opaque security error codes', () => {
    for (const errorCode of [
      'invalid_signature',
      'identity_mismatch',
      'replay',
      'malformed_key',
      'expired',
      'missing_db_key',
      'cipher_version',
      'wrong_db_key',
    ]) {
      const result = sanitizeOlmResult({
        ok: false,
        durationMs: 1,
        messagesRoundtripped: 0,
        accountsCreated: 0,
        oneTimeKeys: 0,
        fallbackKeys: 0,
        persisted: false,
        errorCode,
      });
      expect(result.errorCode).toBe(errorCode);
    }
  });
});
