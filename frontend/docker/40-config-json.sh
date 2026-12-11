#!/bin/sh
# Exécuté par l'image nginx au démarrage : génère la config runtime de l'app Angular
# à partir des variables d'environnement du conteneur.
set -eu
cat > /usr/share/nginx/html/config.json <<JSON
{
  "authEnabled": ${AUTH_ENABLED:-false},
  "tenantId": "${TENANT_ID:-}",
  "clientId": "${SPA_CLIENT_ID:-}",
  "apiScope": "${API_SCOPE:-}"
}
JSON
echo "config.json généré (authEnabled=${AUTH_ENABLED:-false})"
