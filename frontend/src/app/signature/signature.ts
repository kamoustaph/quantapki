import { Component, inject, signal } from '@angular/core';
import { DecimalPipe } from '@angular/common';
import { PkiService, SignResult, VerifyResult, base64ToBytes, download } from '../core/pki.service';

@Component({
  selector: 'app-signature',
  imports: [DecimalPipe],
  templateUrl: './signature.html',
})
export class SignaturePage {
  private readonly pki = inject(PkiService);

  readonly signResults = signal<SignResult[]>([]);
  readonly verifyResult = signal<VerifyResult | null>(null);
  readonly error = signal<string | null>(null);
  readonly busy = signal(false);

  private toSign: File | null = null;
  private toVerify: File | null = null;
  private signatureFile: File | null = null;

  pick(event: Event, target: 'sign' | 'verify' | 'signature'): void {
    const file = (event.target as HTMLInputElement).files?.[0] ?? null;
    if (target === 'sign') this.toSign = file;
    if (target === 'verify') this.toVerify = file;
    if (target === 'signature') this.signatureFile = file;
  }

  /** Signe le même document avec les deux AC pour comparer classique et post-quantique. */
  signBoth(): void {
    if (!this.toSign) return;
    this.busy.set(true);
    this.signResults.set([]);
    for (const caId of ['classic', 'pqc']) {
      this.pki.sign(this.toSign, caId).subscribe({
        next: (r) => {
          this.signResults.update((list) => [...list, r].sort((a, b) => a.caId.localeCompare(b.caId)));
          this.busy.set(false);
        },
        error: (e) => {
          this.error.set(e.status === 403 ? 'Rôle PKI.Admin requis pour signer' : `Signature impossible (HTTP ${e.status})`);
          this.busy.set(false);
        },
      });
    }
  }

  downloadP7s(r: SignResult): void {
    download(`${this.toSign?.name ?? 'document'}.${r.caId}.p7s`, base64ToBytes(r.p7sBase64), 'application/pkcs7-signature');
  }

  verify(): void {
    if (!this.toVerify || !this.signatureFile) return;
    this.pki.verify(this.toVerify, this.signatureFile).subscribe({
      next: (r) => this.verifyResult.set(r),
      error: (e) => this.error.set(`Vérification impossible (HTTP ${e.status})`),
    });
  }
}
