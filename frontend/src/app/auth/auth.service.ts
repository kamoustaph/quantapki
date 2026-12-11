import { Injectable, inject, signal } from '@angular/core';
import { MsalBroadcastService, MsalService } from '@azure/msal-angular';
import { AccountInfo, EventType, InteractionStatus } from '@azure/msal-browser';
import { filter } from 'rxjs';
import { APP_CONFIG } from '../app-config';

/** Façade d'authentification : fonctionne que l'OIDC soit activé ou non. */
@Injectable({ providedIn: 'root' })
export class AuthService {
  private readonly config = inject(APP_CONFIG);
  private readonly msal = inject(MsalService, { optional: true });
  private readonly broadcast = inject(MsalBroadcastService, { optional: true });

  readonly enabled = this.config.authEnabled;
  readonly account = signal<AccountInfo | null>(null);

  init(): void {
    if (!this.enabled || !this.msal || !this.broadcast) {
      return;
    }
    // Traite le retour de redirection depuis login.microsoftonline.com
    this.msal.handleRedirectObservable().subscribe();

    this.broadcast.msalSubject$
      .pipe(filter((e) => e.eventType === EventType.LOGIN_SUCCESS))
      .subscribe((e) => {
        const account = (e.payload as { account?: AccountInfo } | null)?.account ?? null;
        if (account) {
          this.msal!.instance.setActiveAccount(account);
        }
      });

    this.broadcast.inProgress$
      .pipe(filter((s) => s === InteractionStatus.None))
      .subscribe(() => this.refreshAccount());
  }

  login(): void {
    this.msal?.loginRedirect({ scopes: [this.config.apiScope] });
  }

  logout(): void {
    this.msal?.logoutRedirect();
  }

  private refreshAccount(): void {
    const instance = this.msal!.instance;
    let active = instance.getActiveAccount();
    if (!active && instance.getAllAccounts().length > 0) {
      active = instance.getAllAccounts()[0];
      instance.setActiveAccount(active);
    }
    this.account.set(active);
  }
}
