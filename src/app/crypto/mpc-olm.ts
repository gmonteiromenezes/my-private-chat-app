import { InjectionToken } from '@angular/core';
import { registerPlugin } from '@capacitor/core';

import type { MpcOlmPlugin } from './mpc-olm.definitions';

export type { MpcOlmPlugin, OlmRoundtripResult } from './mpc-olm.definitions';

export const MPC_OLM_PLUGIN = new InjectionToken<MpcOlmPlugin>('MpcOlm');

export function createMpcOlmPlugin(): MpcOlmPlugin {
  return registerPlugin<MpcOlmPlugin>('MpcOlm', {
    web: () => import('./mpc-olm.web').then((m) => new m.MpcOlmWeb()),
  });
}
