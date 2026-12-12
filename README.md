<div align="center">

# ⚛️🔐 QuantaPKI

### PKI cloud prête pour l'ère post-quantique — déployée sur Azure avec une chaîne DevOps complète

[![Java](https://img.shields.io/badge/Java-21-ED8B00?logo=openjdk&logoColor=white)](https://openjdk.org/projects/jdk/21/)
[![Spring Boot](https://img.shields.io/badge/Spring%20Boot-4-6DB33F?logo=springboot&logoColor=white)](https://spring.io/projects/spring-boot)
[![Angular](https://img.shields.io/badge/Angular-22-DD0031?logo=angular&logoColor=white)](https://angular.dev)
[![Bouncy Castle](https://img.shields.io/badge/Bouncy%20Castle-1.87-5C2D91)](https://www.bouncycastle.org/)
[![PQC](https://img.shields.io/badge/PQC-ML--DSA%20%C2%B7%20ML--KEM%20%C2%B7%20SLH--DSA-7C3AED)](https://csrc.nist.gov/projects/post-quantum-cryptography)
<br/>
[![Docker](https://img.shields.io/badge/Docker-conteneurisé-2496ED?logo=docker&logoColor=white)](https://www.docker.com/)
[![Terraform](https://img.shields.io/badge/Terraform-modules-844FBA?logo=terraform&logoColor=white)](https://www.terraform.io/)
[![Azure](https://img.shields.io/badge/Microsoft%20Azure-0078D4?logo=microsoftazure&logoColor=white)](https://azure.microsoft.com/)
[![Ansible](https://img.shields.io/badge/Ansible-à%20venir-EE0000?logo=ansible&logoColor=white)](https://www.ansible.com/)
[![GitHub Actions](https://img.shields.io/badge/GitHub%20Actions-à%20venir-2088FF?logo=githubactions&logoColor=white)](https://github.com/features/actions)
[![OpenID Connect](https://img.shields.io/badge/OpenID%20Connect-Entra%20ID-F78C40?logo=openid&logoColor=white)](https://learn.microsoft.com/entra/identity-platform/)

</div>

---

## 📌 En bref

**QuantaPKI** est une infrastructure à clés publiques (PKI) qui fait cohabiter une autorité de certification
**classique (ECDSA)** et une autorité **post-quantique (ML-DSA, FIPS 204)** pour préparer la migration vers la
cryptographie résistante aux ordinateurs quantiques.

- 🧑‍💻 **Application** : Java 21 / Spring Boot 4 + Angular 22, conteneurisée avec Docker
- ☁️ **Infrastructure** : Microsoft Azure, décrite en **Terraform modulaire**, sur 3 environnements (dev / staging / prod)
- 🔄 **DevOps** : construit pas à pas (Ansible, GitHub Actions, OpenID Connect, Azure DevOps)

![Tableau de bord](docs/images/1-dashboard.png)

---

## 🧭 Sommaire

- [Pourquoi ce projet ?](#-pourquoi-ce-projet-)
- [Fonctionnalités](#-fonctionnalités)
- [Architecture applicative](#-architecture-applicative)
- [Infrastructure Azure (Terraform)](#️-infrastructure-azure-terraform)
- [Avancement DevOps](#-avancement-devops)
- [API](#-api)
- [Configuration](#️-configuration)
- [Lancer en local](#-lancer-en-local)
- [Tests](#-tests)

---

## ❓ Pourquoi ce projet ?

Un ordinateur quantique suffisamment puissant casserait **RSA** et **ECDSA** (algorithme de Shor). Les données
chiffrées aujourd'hui peuvent être stockées puis déchiffrées plus tard : c'est le risque
***« harvest now, decrypt later »***.

Le NIST a publié en 2024 les standards post-quantiques **FIPS 203 (ML-KEM)**, **FIPS 204 (ML-DSA)** et
**FIPS 205 (SLH-DSA)**, et l'ANSSI recommande une approche **hybride** pendant la transition.
QuantaPKI montre concrètement à quoi ressemble cette migration.

---

## ✨ Fonctionnalités

| | Domaine | Ce que fait l'application |
|---|---|---|
| 🏛️ | **Hiérarchie d'AC** | 2 chaînes : racine ECDSA P-384 → émettrice ECDSA P-384, et racine **ML-DSA-87** → émettrice **ML-DSA-65**. La clé privée racine est détruite après la création de l'AC émettrice (*offline root*) |
| 📜 | **Émission** | Certificats X.509 v3 par profil (serveur TLS, client mTLS, signature de code, signature de documents), à partir d'une **CSR PKCS#10** (avec preuve de possession) ou d'une clé générée côté serveur |
| 🔑 | **Algorithmes** | RSA 3072, ECDSA P-256/P-384, Ed25519, **ML-DSA-44/65/87**, **SLH-DSA-SHA2-128f** |
| 🚫 | **Révocation** | **CRL** signées (RFC 5280) et répondeur **OCSP** (RFC 6960, avec nonce anti-rejeu), compatibles `openssl` |
| 📡 | **Publication** | Extensions *CRL Distribution Points* et *Authority Information Access* dans chaque certificat |
| ⏰ | **Cycle de vie** | Registre, statut, jours restants, alerte quotidienne d'expiration |
| ✍️ | **Signature électronique** | Signature **CMS / PKCS#7 détachée (.p7s)** en ECDSA et en ML-DSA, vérification publique (intégrité, chaîne de confiance, révocation, validité) |
| 🧪 | **Labo PQC** | Benchmark en direct (tailles de clés et de signatures, temps de calcul) et **chiffrement hybride X25519 + ML-KEM-768** → HKDF → AES-256-GCM |
| 🛡️ | **Sécurité** | API protégée par **OpenID Connect / OAuth2 (Entra ID)**. Les *app roles* Entra ID limitent l'émission, la révocation et la signature au rôle `PKI.Admin` |

| 📜 Certificats | 🧪 Labo post-quantique |
|---|---|
| ![Certificats](docs/images/2-certs.png) | ![Labo](docs/images/3-lab.png) |

---

## 🧱 Architecture applicative

```mermaid
flowchart LR
    U([🌍 Navigateur]) -->|HTTPS| N[nginx<br/>Angular]
    N -->|/api/*| B[Spring Boot API<br/>Bouncy Castle]
    N -->|/pki/* CRL · OCSP · ca.crt| B
    C([openssl / serveurs TLS]) -->|/pki/*| N
    B --> KS[(Magasin PKCS#12<br/>clés des AC)]
    B --> DB[(Registre des certificats<br/>H2 / PostgreSQL)]
    U -. connexion OIDC + PKCE .-> E[Microsoft Entra ID]
    B -. valide le JWT + rôles .-> E
```

---

## ☁️ Infrastructure Azure (Terraform)

L'infrastructure est entièrement décrite en **Terraform**, découpée en **modules réutilisables**, et déployée
sur **3 environnements isolés** (un state Terraform séparé pour chacun).

### 🗺️ Schéma

```mermaid
flowchart TB
    subgraph TF[Terraform]
        direction LR
        root[Module racine<br/>terraform/] --> m1[module<br/>resource-group]
        root --> m2[module<br/>network]
        root --> m3[module<br/>vm]
    end

    subgraph STATE[rg-qpki-tfstate]
        sa[(Storage Account stqpkitf11555<br/>conteneur tfstate<br/>auth Entra ID · versioning · sans clé d'accès)]
    end
    root -. state distant + verrou .-> sa

    subgraph AZ[Azure · belgiumcentral · rg-qpki-ENV]
        subgraph VNET[VNet vnet-qpki-ENV<br/>dev 10.10.0.0/16 · staging 10.20.0.0/16 · prod 10.30.0.0/16]
            subgraph SNET[Subnet snet-qpki-ENV-app]
                vm[🖥️ VM Ubuntu 22.04<br/>Standard_B2ats_v2<br/>clé SSH · identité managée]
            end
        end
        nsg{{NSG nsg-qpki-ENV-app<br/>80/443 depuis Internet<br/>22 depuis une seule IP}}
        pip[IP publique]
    end
    m1 --> AZ
    m2 --> VNET
    m2 --> nsg
    m3 --> vm
    nsg --- SNET
    pip --- vm
    user([🌍 Internet]) --> pip
```

### 📁 Arborescence

```
terraform/
├── versions.tf             # versions Terraform / provider azurerm 4.x + backend azurerm
├── variables.tf            # paramètres communs (projet, région, environnement, tags…)
├── main.tf                 # assemble les modules
├── outputs.tf              # IP publique, noms des ressources…
├── backends/
│   ├── dev.hcl             # state : qpki-dev.tfstate
│   ├── staging.hcl         # state : qpki-staging.tfstate
│   └── prod.hcl            # state : qpki-prod.tfstate
├── environments/
│   ├── dev.tfvars          # VNet 10.10.0.0/16
│   ├── staging.tfvars      # VNet 10.20.0.0/16
│   └── prod.tfvars         # VNet 10.30.0.0/16
└── modules/
    ├── resource-group/     # groupe de ressources + tags
    ├── network/            # VNet, subnet, NSG (SSH restreint à une IP)
    └── vm/                 # VM Ubuntu 22.04, IP publique, NIC, clé SSH, identité managée
```

### 🔐 Choix techniques

- **State distant** dans Azure Storage : partagé, **verrouillé** pendant un `apply`, **versionné**, accessible
  uniquement via **Entra ID** (clés d'accès désactivées, rôle *Storage Blob Data Contributor*)
- **Un state par environnement** : une erreur en dev ne peut pas toucher la prod
- **Modules** : chaque brique a des entrées (`variables.tf`), une logique (`main.tf`) et des sorties (`outputs.tf`)
- **Moindre exposition réseau** : seuls les ports 80/443 sont ouverts au public, et SSH n'est autorisé que depuis une IP d'administration
- **VM sans mot de passe** : authentification SSH par clé, **identité managée** prête pour Azure Key Vault
- **Coût maîtrisé** : VM `Standard_B2ats_v2`, et la VM peut être désallouée ou tout détruit en une commande

### ▶️ Commandes par environnement

```bash
cd terraform
export ARM_SUBSCRIPTION_ID=$(az account show --query id -o tsv)
ENV=dev   # ou staging, ou prod

terraform init -reconfigure -backend-config=backends/$ENV.hcl
terraform fmt -recursive && terraform validate
terraform plan  -var-file=environments/$ENV.tfvars -out=tfplan
terraform apply tfplan

# Arrêter de payer
terraform destroy -var-file=environments/$ENV.tfvars
```

> 💡 `-reconfigure` est indispensable quand on change d'environnement : Terraform se reconnecte au bon state.

---

## 🚀 Avancement DevOps

| Étape | Statut |
|---|---|
| 📦 Dépôt GitHub public | ✅ Fait |
| 🗄️ State Terraform dans Azure Storage (Entra ID, versionné, sans clé) | ✅ Fait |
| 🧩 Terraform en modules : `resource-group`, `network`, `vm` | ✅ Fait |
| 🌍 Multi-environnements dev / staging / prod (states et variables séparés) | ✅ Fait |
| ⚙️ Configuration de la VM et déploiement de l'app avec **Ansible** | 🔜 À venir |
| 🧪 CI **GitHub Actions** : tests, build des images Docker, scan de sécurité | 🔜 À venir |
| 🔑 **OpenID Connect** GitHub ↔ Entra ID (déploiement sans secret) | 🔜 À venir |
| 🚦 CD dev → staging → prod avec **approbation manuelle** | 🔜 À venir |
| 🔐 **Azure Key Vault** : mot de passe du magasin de clés via l'identité managée | 🔜 À venir |
| 👤 Connexion utilisateurs Entra ID + app role `PKI.Admin` | 🔜 À venir |
| 🔷 Pipeline **Azure DevOps** | 🔜 À venir |

---

## 🔌 API

| Méthode | Route | Accès (sécurité activée) |
|---|---|---|
| GET | `/pki/{ca}/crl` · `/pki/{ca}/ca.crt` · `/pki/{ca}/chain.pem` | 🌐 public |
| POST | `/pki/{ca}/ocsp` (`application/ocsp-request`) | 🌐 public |
| GET | `/api/public/cas` · `/api/public/catalog` · `/api/public/info` | 🌐 public |
| POST | `/api/public/verify` | 🌐 public (multipart : `file`, `signature`) |
| GET | `/api/certificates` · `/api/certificates/{id}` · `/api/stats` | 🔓 utilisateur connecté |
| POST | `/api/certificates` · `/api/certificates/{id}/revoke` · `/api/sign` | 🔒 rôle **PKI.Admin** |
| GET / POST | `/api/lab/benchmark` · `/api/lab/hybrid` | 🔓 utilisateur connecté |
| GET | `/api/me` | 🔓 utilisateur connecté (claims du jeton) |

`{ca}` vaut `classic` ou `pqc`.

---

## ⚙️ Configuration

| Variable | Conteneur | Rôle |
|---|---|---|
| `PKI_KEYSTORE_PASSWORD` | backend | Mot de passe du magasin de clés des AC (en production : **Azure Key Vault**) |
| `PKI_PUBLIC_URL` | backend | URL publique écrite dans les certificats (CRL, OCSP) |
| `PKI_DATA_DIR` | backend | Dossier persistant (`/data` dans l'image) |
| `APP_SECURITY_ENABLED` | backend | `true` pour exiger un jeton Entra ID |
| `SPRING_SECURITY_OAUTH2_RESOURCESERVER_JWT_ISSUER_URI` | backend | `https://login.microsoftonline.com/<tenant>/v2.0` |
| `SPRING_SECURITY_OAUTH2_RESOURCESERVER_JWT_AUDIENCES` | backend | Client ID de l'API |
| `AUTH_ENABLED`, `TENANT_ID`, `SPA_CLIENT_ID`, `API_SCOPE` | frontend | Connexion MSAL côté Angular |

---

## 💻 Lancer en local

```bash
docker compose up --build                      # puis http://localhost:8080

# ou sans Docker
cd backend && ./mvnw spring-boot:run           # API sur :8080
cd frontend && npm ci && npx ng serve          # UI sur :4200 (proxy /api et /pki → :8080)
```

Tester avec `openssl` (exemple avec un certificat ECDSA émis par l'AC classique) :

```bash
curl -s http://localhost:8080/pki/classic/ca.crt | openssl x509 -inform DER -out ca.pem
openssl ocsp -issuer ca.pem -cert mon-cert.pem -url http://localhost:8080/pki/classic/ocsp -resp_text
curl -s http://localhost:8080/pki/classic/crl | openssl crl -inform DER -noout -text
```

> ℹ️ Les certificats ML-DSA nécessitent **OpenSSL 3.5 ou plus** pour être lus par `openssl`.

---

## ✅ Tests

```bash
cd backend && ./mvnw test                      # 17 tests : AC, CSR, CRL, OCSP, signature CMS, KEM hybride, sécurité JWT/rôles
cd frontend && npx ng test --watch=false       # tests Vitest des composants
```

---

<div align="center">

Réalisé par **Moustapha KA** — Université Paris 8 🎓

*Cryptographie · PKI · Cloud Azure · DevOps*

</div>
