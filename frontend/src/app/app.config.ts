import { ApplicationConfig, provideBrowserGlobalErrorListeners } from '@angular/core';
import { provideHttpClient, withInterceptorsFromDi } from '@angular/common/http';
import { provideRouter } from '@angular/router';
import { PublicClientApplication } from '@azure/msal-browser';
import { routes } from './app.routes';
import { APP_CONFIG, AppConfig } from './app-config';
import { msalProviders } from './auth/msal.providers';

export function buildAppConfig(cfg: AppConfig, msal: PublicClientApplication | null): ApplicationConfig {
  return {
    providers: [
      provideBrowserGlobalErrorListeners(),
      provideRouter(routes),
      provideHttpClient(withInterceptorsFromDi()),
      { provide: APP_CONFIG, useValue: cfg },
      ...(msal ? msalProviders(cfg, msal) : []),
    ],
  };
}
