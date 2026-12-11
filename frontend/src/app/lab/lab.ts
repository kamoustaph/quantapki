import { Component, computed, inject, signal } from '@angular/core';
import { DecimalPipe } from '@angular/common';
import { FormsModule } from '@angular/forms';
import { HybridDemo, KemBench, PkiService, SignatureBench } from '../core/pki.service';

@Component({
  selector: 'app-lab',
  imports: [DecimalPipe, FormsModule],
  templateUrl: './lab.html',
})
export class Lab {
  private readonly pki = inject(PkiService);

  readonly signatures = signal<SignatureBench[]>([]);
  readonly kems = signal<KemBench[]>([]);
  readonly hybrid = signal<HybridDemo | null>(null);
  readonly running = signal(false);
  readonly error = signal<string | null>(null);
  message = 'Rendez-vous à 14h, mot de passe du coffre : quantique2030';

  readonly maxSig = computed(() => Math.max(1, ...this.signatures().map((s) => s.signatureBytes)));
  readonly maxKemPk = computed(() => Math.max(1, ...this.kems().map((k) => k.publicKeyBytes)));

  runBenchmark(): void {
    this.running.set(true);
    this.pki.benchmark(20).subscribe({
      next: (r) => {
        this.signatures.set(r.signatures);
        this.kems.set(r.kems);
        this.running.set(false);
      },
      error: (e) => {
        this.error.set(`Benchmark impossible (HTTP ${e.status})`);
        this.running.set(false);
      },
    });
  }

  runHybrid(): void {
    this.pki.hybrid(this.message).subscribe({
      next: (r) => this.hybrid.set(r),
      error: (e) => this.error.set(`Démonstration impossible (HTTP ${e.status})`),
    });
  }
}
