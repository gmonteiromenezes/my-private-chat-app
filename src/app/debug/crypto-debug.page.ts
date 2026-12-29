import { Component, inject, signal } from '@angular/core';
import { RouterLink } from '@angular/router';
import {
  IonBackButton,
  IonButtons,
  IonContent,
  IonHeader,
  IonTitle,
  IonToolbar,
} from '@ionic/angular';

import type { OlmRoundtripResult } from '../crypto/mpc-olm.definitions';
import { OlmDebugService } from '../crypto/olm-debug.service';

@Component({
  selector: 'app-crypto-debug',
  templateUrl: './crypto-debug.page.html',
  styleUrls: ['./crypto-debug.page.scss'],
  imports: [RouterLink, IonHeader, IonToolbar, IonTitle, IonContent, IonButtons, IonBackButton],
})
export class CryptoDebugPage {
  private readonly olmDebug = inject(OlmDebugService);

  readonly running = signal(false);
  readonly result = signal<OlmRoundtripResult | null>(null);

  async run(): Promise<void> {
    if (this.running()) {
      return;
    }
    this.running.set(true);
    try {
      this.result.set(await this.olmDebug.runRoundtrip());
    } finally {
      this.running.set(false);
    }
  }
}
