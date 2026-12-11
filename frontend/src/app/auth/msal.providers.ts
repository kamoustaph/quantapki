import { HTTP_INTERCEPTORS } from '@angular/common/http';
import { Provider } from '@angular/core';
import {
  MSAL_GUARD_CONFIG,
  MSAL_INSTANCE,
  MSAL_INTERCEPTOR_CONFIG,
  MsalBroadcastService,
  MsalGuard,
  MsalGuardConfiguration,
  MsalInterceptor,
  MsalInterceptorConfiguration,
  MsalService,
} from '@azure/msal-angular';
import { BrowserCacheLocation, InteractionType, PublicClientApplication } from '@azure/msal-browser';
import { AppConfig } from '../app-config';

/**
 * Connexion Entra ID avec MSAL : flux "authorization code + PKCE" (standard OIDC pour une SPA).
 * - MsalGuard     : redirige vers la page de connexion Microsoft si la route est protégée
 * - MsalInterceptor : ajoute "Authorization: Bearer <access_token>" sur les appels à /api/
 */
export function createMsalInstance(cfg: AppConfig): PublicClientApplication {
  return new PublicClientApplication({
    auth: {
      clientId: cfg.clientId,
      authority: `https://login.microsoftonline.com/${cfg.tenantId}`,
      redirectUri: window.location.origin,
      postLogoutRedirectUri: window.location.origin,
    },
    cache: { cacheLocation: BrowserCacheLocation.SessionStorage },
  });
}

export function msalProviders(cfg: AppConfig, instance: PublicClientApplication): Provider[] {
  const guardConfig: MsalGuardConfiguration = {
    interactionType: InteractionType.Redirect,
    authRequest: { scopes: [cfg.apiScope] },
  };

  const interceptorConfig: MsalInterceptorConfiguration = {
    interactionType: InteractionType.Redirect,
    protectedResourceMap: new Map([
      [`${window.location.origin}/api/public/`, null], // endpoints publics : pas de jeton
      [`${window.location.origin}/api/`, [cfg.apiScope]],
    ]),
  };

  return [
    { provide: HTTP_INTERCEPTORS, useClass: MsalInterceptor, multi: true },
    { provide: MSAL_INSTANCE, useValue: instance },
    { provide: MSAL_GUARD_CONFIG, useValue: guardConfig },
    { provide: MSAL_INTERCEPTOR_CONFIG, useValue: interceptorConfig },
    MsalService,
    MsalGuard,
    MsalBroadcastService,
  ];
}
