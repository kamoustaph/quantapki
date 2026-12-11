import { Component, OnInit, inject, signal } from '@angular/core';
import { RouterLink, RouterLinkActive, RouterOutlet } from '@angular/router';
import { AuthService } from './auth/auth.service';
import { ApiInfo, PkiService } from './core/pki.service';

@Component({
  selector: 'app-root',
  imports: [RouterOutlet, RouterLink, RouterLinkActive],
  templateUrl: './app.html',
  styleUrl: './app.scss',
})
export class App implements OnInit {
  protected readonly auth = inject(AuthService);
  private readonly pki = inject(PkiService);
  protected readonly info = signal<ApiInfo | null>(null);

  ngOnInit(): void {
    this.auth.init();
    this.pki.info().subscribe({ next: (i) => this.info.set(i), error: () => this.info.set(null) });
  }
}
