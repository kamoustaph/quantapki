import { Component, OnInit, computed, inject, signal } from '@angular/core';
import { DatePipe } from '@angular/common';
import { RouterLink } from '@angular/router';
import { CertificateAuthority, PkiService, PkiStats, download } from '../core/pki.service';

@Component({
  selector: 'app-dashboard',
  imports: [DatePipe, RouterLink],
  templateUrl: './dashboard.html',
})
export class Dashboard implements OnInit {
  private readonly pki = inject(PkiService);

  readonly cas = signal<CertificateAuthority[]>([]);
  readonly stats = signal<PkiStats | null>(null);
  readonly error = signal<string | null>(null);

  readonly pqcPercent = computed(() => {
    const s = this.stats();
    return s && s.total ? Math.round((s.postQuantum / s.total) * 100) : 0;
  });
  readonly algorithms = computed(() => {
    const s = this.stats();
    if (!s) return [];
    const max = Math.max(1, ...Object.values(s.byAlgorithm));
    return Object.entries(s.byAlgorithm).map(([name, count]) => ({
      name,
      count,
      pqc: name.startsWith('ML_') || name.startsWith('SLH_'),
      width: (count / max) * 100,
    }));
  });

  ngOnInit(): void {
    this.pki.cas().subscribe({ next: (c) => this.cas.set(c), error: (e) => this.fail(e) });
    this.pki.stats().subscribe({ next: (s) => this.stats.set(s), error: (e) => this.fail(e) });
  }

  downloadChain(ca: CertificateAuthority): void {
    download(`${ca.id}-chain.pem`, ca.chainPem);
  }

  private fail(e: { status: number }): void {
    this.error.set(`Impossible de joindre l'API (HTTP ${e.status})`);
  }
}
