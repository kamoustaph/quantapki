package fr.portfolio.qpki.config;

import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * Configuration de la PKI (préfixe "app.pki" dans application.yml).
 *
 * @param dataDir          dossier persistant : magasin de clés PKCS#12 des AC + base H2
 * @param keystorePassword mot de passe du magasin de clés (en prod : injecté depuis Azure Key Vault)
 * @param publicUrl        URL publique, écrite dans les certificats (CRL, OCSP, AIA)
 * @param organization     champ O= des noms distinctifs
 * @param expiryWarningDays seuil d'alerte d'expiration
 */
@ConfigurationProperties(prefix = "app.pki")
public record PkiProperties(String dataDir, String keystorePassword, String publicUrl,
                            String organization, int expiryWarningDays) { }
