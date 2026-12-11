import { inject } from '@angular/core';
import { CanActivateFn } from '@angular/router';
import { MsalGuard } from '@azure/msal-angular';
import { APP_CONFIG } from '../app-config';

/** Si l'OIDC est désactivé, tout est accessible ; sinon on délègue au MsalGuard. */
export const authGuard: CanActivateFn = (route, state) => {
  if (!inject(APP_CONFIG).authEnabled) {
    return true;
  }
  return inject(MsalGuard).canActivate(route, state);
};
