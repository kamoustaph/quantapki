import { bootstrapApplication } from '@angular/platform-browser';
import { App } from './app/app';
import { loadConfig } from './app/app-config';
import { buildAppConfig } from './app/app.config';
import { createMsalInstance } from './app/auth/msal.providers';

// 1) on lit /config.json, 2) on initialise MSAL si besoin, 3) on démarre Angular
(async () => {
  const cfg = await loadConfig();
  const msal = cfg.authEnabled ? createMsalInstance(cfg) : null;
  if (msal) {
    await msal.initialize();
  }
  await bootstrapApplication(App, buildAppConfig(cfg, msal));
})().catch((err) => console.error(err));
