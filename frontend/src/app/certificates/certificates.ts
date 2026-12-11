import { Component, OnInit, computed, inject, signal } from '@angular/core';
import { DatePipe } from '@angular/common';
import { FormsModule } from '@angular/forms';
import { Catalog, IssueResponse, IssuedCertificate, PkiService, download } from '../core/pki.service';

@Component({
  selector: 'app-certificates',
  imports: [FormsModule, DatePipe],
  templateUrl: './certificates.html',
})
export class Certificates implements OnInit {
  private readonly pki = inject(PkiService);

  readonly catalog = signal<Catalog | null>(null);
  readonly certificates = signal<IssuedCertificate[]>([]);
  readonly issued = signal<IssueResponse | null>(null);
  readonly error = signal<string | null>(null);
  readonly ocspResult = signal<{ id: number; text: string } | null>(null);
  readonly filter = signal('');

  // Formulaire d'émission
  mode: 'generate' | 'csr' = 'generate';
  commonName = '';
  dnsNames = '';
  profile = 'TLS_SERVER';
  keyAlgorithm = 'ML_DSA_65';
  validityDays = 90;
  csrPem = '';
  revokeReason = 'KEY_COMPROMISE';

  readonly filtered = computed(() => {
    const f = this.filter().toLowerCase();
    return this.certificates().filter(
      (c) => !f || c.commonName.toLowerCase().includes(f) || c.keyAlgorithm.toLowerCase().includes(f),
    );
  });

  ngOnInit(): void {
    this.pki.catalog().subscribe((c) => this.catalog.set(c));
    this.load();
  }

  load(): void {
    this.pki.certificates().subscribe({
      next: (c) => this.certificates.set(c),
      error: (e) => this.error.set(`Chargement impossible (HTTP ${e.status})`),
    });
  }

  issue(): void {
    this.error.set(null);
    this.pki
      .issue({
        commonName: this.commonName.trim(),
        dnsNames: this.dnsNames.split(',').map((d) => d.trim()).filter((d) => d),
        profile: this.profile,
        keyAlgorithm: this.mode === 'generate' ? this.keyAlgorithm : undefined,
        validityDays: this.validityDays,
        csrPem: this.mode === 'csr' ? this.csrPem : undefined,
      })
      .subscribe({
        next: (r) => {
          this.issued.set(r);
          this.load();
        },
        error: (e) =>
          this.error.set(e.status === 403 ? 'Rôle PKI.Admin requis pour émettre' : `Émission refusée : ${e.error?.error ?? 'requête invalide'}`),
      });
  }

  downloadIssued(kind: 'cert' | 'chain' | 'key'): void {
    const r = this.issued();
    if (!r) return;
    const cn = r.certificate.commonName.replace(/[^a-zA-Z0-9.-]/g, '_');
    if (kind === 'cert') download(`${cn}.crt.pem`, r.certificatePem);
    if (kind === 'chain') download(`${cn}.chain.pem`, r.chainPem);
    if (kind === 'key' && r.privateKeyPem) download(`${cn}.key.pem`, r.privateKeyPem);
  }

  downloadPem(c: IssuedCertificate): void {
    this.pki.pem(c.id).subscribe((pem) => download(`${c.commonName}.crt.pem`, pem));
  }

  checkOcsp(c: IssuedCertificate): void {
    this.pki.ocsp(c.id).subscribe((r) => this.ocspResult.set({ id: c.id, text: r.result }));
  }

  revoke(c: IssuedCertificate): void {
    this.pki.revoke(c.id, this.revokeReason).subscribe({
      next: () => this.load(),
      error: (e) => this.error.set(e.status === 403 ? 'Rôle PKI.Admin requis pour révoquer' : `Révocation refusée (HTTP ${e.status})`),
    });
  }
}
