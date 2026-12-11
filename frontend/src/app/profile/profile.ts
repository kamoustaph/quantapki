import { Component, OnInit, inject, signal } from '@angular/core';
import { JsonPipe, KeyValuePipe } from '@angular/common';
import { PkiService } from '../core/pki.service';
import { AuthService } from '../auth/auth.service';

/** Affiche les claims du jeton tels que l'API les a reçus et validés : idéal pour une démo OIDC. */
@Component({
  selector: 'app-profile',
  imports: [KeyValuePipe, JsonPipe],
  template: `
    <section class="card">
      <h2>Mon identité (OpenID Connect)</h2>
      @if (!auth.enabled) {
        <p class="alert warn">La connexion Entra ID n'est pas encore activée : l'API répond en mode anonyme.</p>
      }
      <p>Claims du jeton reçus et validés par l'API Spring Boot (<code>GET /api/me</code>).
         Le claim <code>roles</code> vient des <em>app roles</em> Entra ID : <code>PKI.Admin</code> autorise l'émission.</p>
      <div class="table-wrap">
        <table>
          @for (claim of claims() | keyvalue; track claim.key) {
            <tr><td><code>{{ claim.key }}</code></td><td class="break">{{ claim.value | json }}</td></tr>
          }
        </table>
      </div>
    </section>
  `,
})
export class Profile implements OnInit {
  protected readonly auth = inject(AuthService);
  private readonly pki = inject(PkiService);
  protected readonly claims = signal<Record<string, unknown>>({});

  ngOnInit(): void {
    this.pki.me().subscribe((c) => this.claims.set(c));
  }
}
