import { ComponentFixture, TestBed } from '@angular/core/testing';
import { provideRouter } from '@angular/router';
import { provideIonicAngular } from '@ionic/angular';

import { OlmDebugService } from '../crypto/olm-debug.service';
import { CryptoDebugPage } from './crypto-debug.page';

describe('CryptoDebugPage', () => {
  let fixture: ComponentFixture<CryptoDebugPage>;
  let olmDebug: jasmine.SpyObj<OlmDebugService>;

  beforeEach(async () => {
    olmDebug = jasmine.createSpyObj<OlmDebugService>('OlmDebugService', ['runRoundtrip']);
    await TestBed.configureTestingModule({
      imports: [CryptoDebugPage],
      providers: [
        provideIonicAngular(),
        provideRouter([]),
        { provide: OlmDebugService, useValue: olmDebug },
      ],
    }).compileComponents();

    fixture = TestBed.createComponent(CryptoDebugPage);
    fixture.detectChanges();
  });

  it('shows ok, counts and duration without secret fields', async () => {
    olmDebug.runRoundtrip.and.resolveTo({
      ok: true,
      durationMs: 42,
      messagesRoundtripped: 6,
      accountsCreated: 2,
      oneTimeKeys: 10,
      fallbackKeys: 2,
      persisted: true,
    });

    await fixture.componentInstance.run();
    fixture.detectChanges();

    const text = (fixture.nativeElement as HTMLElement).textContent ?? '';
    expect(text).toContain('ok');
    expect(text).toContain('6');
    expect(text).toContain('42');
    expect(text).not.toContain('BEGIN');
    expect(text).not.toContain('mpc.probe');
    expect(text).not.toMatch(/[A-Za-z0-9+/]{40,}={0,2}/);
  });

  it('shows falha and a sanitized error code', async () => {
    olmDebug.runRoundtrip.and.resolveTo({
      ok: false,
      durationMs: 0,
      messagesRoundtripped: 0,
      accountsCreated: 0,
      oneTimeKeys: 0,
      fallbackKeys: 0,
      persisted: false,
      errorCode: 'unavailable',
    });

    await fixture.componentInstance.run();
    fixture.detectChanges();

    const text = (fixture.nativeElement as HTMLElement).textContent ?? '';
    expect(text).toContain('falha');
    expect(text).toContain('unavailable');
  });
});
