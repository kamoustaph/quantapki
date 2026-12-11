# ---------- Étape 1 : build Angular ----------
FROM node:22-alpine AS build
WORKDIR /build
COPY package.json package-lock.json ./
RUN npm ci
COPY . .
RUN npx ng build --configuration production

# ---------- Étape 2 : nginx sert les fichiers statiques et relaie /api vers le backend ----------
FROM nginx:stable-alpine
COPY docker/nginx.conf /etc/nginx/conf.d/default.conf
COPY docker/40-config-json.sh /docker-entrypoint.d/40-config-json.sh
RUN chmod +x /docker-entrypoint.d/40-config-json.sh
COPY --from=build /build/dist/frontend/browser /usr/share/nginx/html

# Variables lues au démarrage pour générer /config.json (voir docker/40-config-json.sh)
ENV AUTH_ENABLED=false \
    TENANT_ID="" \
    SPA_CLIENT_ID="" \
    API_SCOPE=""

EXPOSE 80
HEALTHCHECK --interval=30s --timeout=3s CMD wget -qO- http://127.0.0.1/healthz || exit 1
