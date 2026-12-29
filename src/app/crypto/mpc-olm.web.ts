import { WebPlugin } from '@capacitor/core';

import type { MpcOlmPlugin, OlmRoundtripResult } from './mpc-olm.definitions';

/**
 * Browser / `ionic serve`: fail closed. No WASM, no JS crypto, no keys.
 */
export class MpcOlmWeb extends WebPlugin implements MpcOlmPlugin {
  async runLocalRoundtrip(): Promise<OlmRoundtripResult> {
    throw this.unavailable('Olm só está disponível no app nativo (iOS/Android)');
  }
}
