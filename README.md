# ⚛️🔐 QuantaPKI — PKI cloud prête pour l'ère post-quantique

**QuantaPKI** est une infrastructure à clés publiques (PKI) déployée sur Azure. Elle fait cohabiter une
autorité de certification **classique (ECDSA)** et une autorité **post-quantique (ML-DSA, FIPS 204)**
pour préparer la migration vers la cryptographie résistante aux ordinateurs quantiques.

Application **Java 21 / Spring Boot 4 + Angular 22**, conteneurisée avec **Docker**. Son infrastructure
et sa chaîne de déploiement sont construites pas à pas avec **Terraform, Ansible, GitHub Actions,
Azure DevOps et OpenID Connect (Entra ID)**.

> 🚧 Les parties ops sont construites étape par étape : ce README sera complété au fil du projet.

![Tableau de bord](docs/images/1-dashboard.png)

## Pourquoi ce projet ?

Un ordinateur quantique suffisamment puissant casserait RSA et ECDSA (algorithme de Shor). Les données
chiffrées aujourd'hui peuvent être stockées puis déchiffrées plus tard : c'est le risque
*« harvest now, decrypt later »*. Le NIST a publié en 2024 les standards post-quantiques **FIPS 203
(ML-KEM)**, **FIPS 204 (ML-DSA)** et **FIPS 205 (SLH-DSA)**, et l'ANSSI recommande une approche
**hybride** pendant la transition. Ce projet montre concrètement à quoi ressemble cette migration.

## Fonctionnalités

| Domaine | Ce que fait l'application |
|---|---|
| **Hiérarchie d'AC** | 2 chaînes : racine ECDSA P-384 → émettrice ECDSA P-384, et racine **ML-DSA-87** → émettrice **ML-DSA-65**. La clé privée racine est détruite après la création de l'AC émettrice (*offline root*) |
| **Émission** | Certificats X.509 v3 par profil (serveur TLS, client mTLS, signature de code, signature de documents), à partir d'une **CSR PKCS#10** (avec preuve de possession) ou d'une clé générée côté serveur |
| **Algorithmes** | RSA 3072, ECDSA P-256/P-384, Ed25519, **ML-DSA-44/65/87**, **SLH-DSA-SHA2-128f** |
| **Révocation** | **CRL** signées (RFC 5280) et répondeur **OCSP** (RFC 6960, avec nonce anti-rejeu), compatibles `openssl` |
| **Publication** | Extensions CRL Distribution Points et Authority Information Access dans chaque certificat |
| **Cycle de vie** | Registre, statut, jours restants, alerte quotidienne d'expiration |
| **Signature électronique** | Signature **CMS / PKCS#7 détachée (.p7s)** en ECDSA et en ML-DSA, vérification publique (intégrité, chaîne de confiance, révocation, validité) |
| **Labo PQC** | Benchmark en direct (tailles de clés et de signatures, temps de calcul) et démonstration d'un **chiffrement hybride X25519 + ML-KEM-768** → HKDF → AES-256-GCM |
| **Sécurité** | API protégée par **OpenID Connect / OAuth2 (Entra ID)**, *app roles* Entra ID : seul `PKI.Admin` peut émettre, révoquer et signer |

| Certificats | Labo post-quantique |
|---|---|
| ![Certificats](docs/images/2-certs.png) | ![Labo](docs/images/3-lab.png) |

## Architecture applicative

```mermaid
flowchart LR
    U([Navigateur]) -->|HTTPS| N[nginx<br/>Angular]
    N -->|/api/*| B[Spring Boot API<br/>Bouncy Castle]
    N -->|/pki/* CRL · OCSP · ca.crt| B
    C([openssl / serveurs TLS]) -->|/pki/*| N
    B --> KS[(Magasin PKCS#12<br/>clés des AC)]
    B --> DB[(Registre des certificats<br/>H2 / PostgreSQL)]
    U -. connexion OIDC + PKCE .-> E[Microsoft Entra ID]
    B -. valide le JWT + rôles .-> E
```

## API

| Méthode | Route | Accès (sécurité activée) |
|---|---|---|
| GET | `/pki/{ca}/crl` · `/pki/{ca}/ca.crt` · `/pki/{ca}/chain.pem` | public |
| POST | `/pki/{ca}/ocsp` (`application/ocsp-request`) | public |
| GET | `/api/public/cas` · `/api/public/catalog` · `/api/public/info` | public |
| POST | `/api/public/verify` | public (multipart : `file`, `signature`) |
| GET | `/api/certificates` · `/api/certificates/{id}` · `/api/stats` | utilisateur connecté |
| POST | `/api/certificates` · `/api/certificates/{id}/revoke` · `/api/sign` | rôle **PKI.Admin** |
| GET / POST | `/api/lab/benchmark` · `/api/lab/hybrid` | utilisateur connecté |
| GET | `/api/me` | utilisateur connecté (claims du jeton) |

`ca` vaut `classic` ou `pqc`.

## Configuration

| Variable | Conteneur | Rôle |
|---|---|---|
| `PKI_KEYSTORE_PASSWORD` | backend | Mot de passe du magasin de clés des AC (en production : **Azure Key Vault**) |
| `PKI_PUBLIC_URL` | backend | URL publique écrite dans les certificats (CRL, OCSP) |
| `PKI_DATA_DIR` | backend | Dossier persistant (`/data` dans l'image) |
| `APP_SECURITY_ENABLED` | backend | `true` pour exiger un jeton Entra ID |
| `SPRING_SECURITY_OAUTH2_RESOURCESERVER_JWT_ISSUER_URI` | backend | `https://login.microsoftonline.com/<tenant>/v2.0` |
| `SPRING_SECURITY_OAUTH2_RESOURCESERVER_JWT_AUDIENCES` | backend | Client ID de l'API |
| `AUTH_ENABLED`, `TENANT_ID`, `SPA_CLIENT_ID`, `API_SCOPE` | frontend | Connexion MSAL côté Angular |

## Lancer en local

```bash
docker compose up --build                      # puis http://localhost:8080

# ou sans Docker
cd backend && ./mvnw spring-boot:run           # API sur :8080
cd frontend && npm ci && npx ng serve          # UI sur :4200 (proxy /api et /pki → :8080)
```

Tester avec openssl (exemple avec un certificat ECDSA émis par l'AC classique) :

```bash
curl -s http://localhost:8080/pki/classic/ca.crt | openssl x509 -inform DER -out ca.pem
openssl ocsp -issuer ca.pem -cert mon-cert.pem -url http://localhost:8080/pki/classic/ocsp -resp_text
curl -s http://localhost:8080/pki/classic/crl | openssl crl -inform DER -noout -text
```

> Les certificats ML-DSA nécessitent **OpenSSL 3.5 ou plus** pour être lus par `openssl`.

## Tests

```bash
cd backend && ./mvnw test                      # 17 tests : AC, CSR, CRL, OCSP, signature CMS, KEM hybride, sécurité JWT/rôles
cd frontend && npx ng test --watch=false       # tests Vitest des composants
```

## Feuille de route DevOps

- [ ] Dépôt GitHub
- [ ] State Terraform dans Azure Storage
- [ ] Infrastructure Azure avec Terraform (réseau, NSG, VM, Key Vault)
- [ ] Configuration de la VM et déploiement avec Ansible
- [ ] CI GitHub Actions (tests, images Docker, scan de sécurité)
- [ ] CD GitHub Actions → Azure avec OpenID Connect (sans secret)
- [ ] Connexion Entra ID (OIDC) + app roles `PKI.Admin`
- [ ] Mot de passe du magasin de clés dans Azure Key Vault (identité managée)
- [ ] Pipeline Azure DevOps
- [ ] HTTPS, coûts maîtrisés, destruction en un clic

---
Réalisé par **Moustapha KA** — Université Paris 8.
