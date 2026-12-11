import { InjectionToken } from '@angular/core';

/**
 * Configuration lue AU DÉMARRAGE depuis /config.json (et non compilée dans le bundle).
 * Avantage DevOps : la même image Docker sert dans tous les environnements ;
 * seul ce fichier change (il est généré par le conteneur nginx à partir de variables d'environnement).
 */
export interface AppConfig {
  authEnabled: boolean;
  tenantId: string;
  clientId: string; // app registration de la SPA (Entra ID)
  apiScope: string; // ex: api://<client-id-api>/access_as_user
}

export const APP_CONFIG = new InjectionToken<AppConfig>('APP_CONFIG');

export async function loadConfig(): Promise<AppConfig> {
  try {
    const res = await fetch('/config.json', { cache: 'no-store' });
    return (await res.json()) as AppConfig;
  } catch {
    return { authEnabled: false, tenantId: '', clientId: '', apiScope: '' };
  }
}
