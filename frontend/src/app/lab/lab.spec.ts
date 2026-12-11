import { TestBed } from '@angular/core/testing';
import { provideHttpClient } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { Lab } from './lab';

describe('Lab', () => {
  it('affiche le résultat du chiffrement hybride', async () => {
    await TestBed.configureTestingModule({
      imports: [Lab],
      providers: [provideHttpClient(), provideHttpClientTesting()],
    }).compileComponents();
    const http = TestBed.inject(HttpTestingController);
    const fixture = TestBed.createComponent(Lab);
    fixture.componentInstance.runHybrid();
    http.expectOne(`${window.location.origin}/api/lab/hybrid`).flush({
      plaintext: 'x', recovered: 'x', success: true, x25519PublicKeyBytes: 44, mlKemPublicKeyBytes: 1206,
      mlKemCiphertextBytes: 1088, x25519SharedSecret: 'aa', mlKemSharedSecret: 'bb', derivedAesKey: 'cc',
      ciphertextBase64: 'dd', steps: ['1. étape'],
    });
    await fixture.whenStable();
    expect((fixture.nativeElement as HTMLElement).textContent).toContain('Aller-retour réussi');
  });
});
