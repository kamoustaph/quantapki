import { TestBed } from '@angular/core/testing';
import { provideHttpClient } from '@angular/common/http';
import { provideHttpClientTesting } from '@angular/common/http/testing';
import { provideRouter } from '@angular/router';
import { App } from './app';
import { APP_CONFIG } from './app-config';

describe('App', () => {
  it('affiche la navigation et le badge "OIDC désactivé"', async () => {
    await TestBed.configureTestingModule({
      imports: [App],
      providers: [
        provideRouter([]),
        provideHttpClient(),
        provideHttpClientTesting(),
        { provide: APP_CONFIG, useValue: { authEnabled: false, tenantId: '', clientId: '', apiScope: '' } },
      ],
    }).compileComponents();

    const fixture = TestBed.createComponent(App);
    await fixture.whenStable();
    const text = (fixture.nativeElement as HTMLElement).textContent ?? '';
    expect(text).toContain('QuantaPKI');
    expect(text).toContain('Labo PQC');
    expect(text).toContain('OIDC désactivé');
  });
});
