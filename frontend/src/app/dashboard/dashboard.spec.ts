import { TestBed } from '@angular/core/testing';
import { provideHttpClient } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { provideRouter } from '@angular/router';
import { Dashboard } from './dashboard';

const api = `${window.location.origin}/api`;

describe('Dashboard', () => {
  it('affiche les deux AC et le pourcentage de certificats post-quantiques', async () => {
    await TestBed.configureTestingModule({
      imports: [Dashboard],
      providers: [provideRouter([]), provideHttpClient(), provideHttpClientTesting()],
    }).compileComponents();
    const http = TestBed.inject(HttpTestingController);
    const fixture = TestBed.createComponent(Dashboard);
    fixture.detectChanges();

    http.expectOne(`${api}/public/cas`).flush([
      { id: 'classic', name: 'AC classique (ECDSA)', family: 'CLASSIC', algorithm: 'ECDSA P-384', rootAlgorithm: 'SHA384WITHECDSA',
        rootSubject: 'CN=Root', issuingSubject: 'CN=Issuing', notAfter: '2036-01-01T00:00:00Z', publicKeyBytes: 120, chainPem: '' },
      { id: 'pqc', name: 'AC post-quantique (ML-DSA)', family: 'PQC', algorithm: 'ML-DSA-65', rootAlgorithm: 'ML-DSA-87',
        rootSubject: 'CN=Root PQC', issuingSubject: 'CN=Issuing PQC', notAfter: '2036-01-01T00:00:00Z', publicKeyBytes: 1974, chainPem: '' },
    ]);
    http.expectOne(`${api}/stats`).flush({
      total: 4, valid: 3, revoked: 1, expired: 0, expiringSoon: 0, postQuantum: 3,
      byAlgorithm: { ECDSA_P256: 1, ML_DSA_65: 3 }, expiryWarningDays: 30,
    });
    await fixture.whenStable();

    const text = (fixture.nativeElement as HTMLElement).textContent ?? '';
    expect(text).toContain('AC post-quantique (ML-DSA)');
    expect(text).toContain('1974 octets');
    expect(text).toContain('75 %');
  });
});
