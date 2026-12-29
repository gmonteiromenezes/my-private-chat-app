import { inject, Injectable } from '@angular/core';

import { MPC_OLM_PLUGIN, type OlmRoundtripResult } from './mpc-olm';

const ALLOWED_ERROR_CODES = new Set([
  'account_setup',
  'session_create',
  'encrypt',
  'decrypt',
  'plaintext_mismatch',
  'unexpected_message_type',
  'pickle',
  'unpickle',
  'store',
  'invalid_pickle_key',
  'rng',
  'missing_one_time_key',
  'missing_fallback_key',
  'invalid_signature',
  'identity_mismatch',
  'replay',
  'malformed_key',
  'busy',
  'expired',
  'missing_db_key',
  'cipher_version',
  'wrong_db_key',
  'unavailable',
  'native_failed',
]);

const EMPTY: OlmRoundtripResult = {
  ok: false,
  durationMs: 0,
  messagesRoundtripped: 0,
  accountsCreated: 0,
  oneTimeKeys: 0,
  fallbackKeys: 0,
  persisted: false,
};

@Injectable({ providedIn: 'root' })
export class OlmDebugService {
  private readonly plugin = inject(MPC_OLM_PLUGIN);

  async runRoundtrip(): Promise<OlmRoundtripResult> {
    try {
      return sanitizeOlmResult(await this.plugin.runLocalRoundtrip());
    } catch {
      return { ...EMPTY, errorCode: 'unavailable' };
    }
  }
}

export function sanitizeOlmResult(result: OlmRoundtripResult): OlmRoundtripResult {
  return {
    ok: result.ok === true,
    durationMs: asNonNegativeInt(result.durationMs),
    messagesRoundtripped: asNonNegativeInt(result.messagesRoundtripped),
    accountsCreated: asNonNegativeInt(result.accountsCreated),
    oneTimeKeys: asNonNegativeInt(result.oneTimeKeys),
    fallbackKeys: asNonNegativeInt(result.fallbackKeys),
    persisted: result.persisted === true,
    errorCode: sanitizeErrorCode(result.errorCode),
  };
}

function sanitizeErrorCode(code: string | undefined): string | undefined {
  if (!code) {
    return undefined;
  }
  if (ALLOWED_ERROR_CODES.has(code)) {
    return code;
  }
  return 'native_failed';
}

function asNonNegativeInt(value: number): number {
  if (typeof value !== 'number' || !Number.isFinite(value) || value < 0) {
    return 0;
  }
  return Math.floor(value);
}
