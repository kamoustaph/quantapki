package fr.portfolio.qpki.cert;

import fr.portfolio.qpki.ca.CertificateProfile;
import fr.portfolio.qpki.crypto.KeyAlgorithm;
import jakarta.validation.constraints.*;
import java.util.List;

/**
 * Demande de certificat. Deux modes :
 *  - csrPem fourni : le demandeur garde sa clé privée (bonne pratique) ;
 *  - csrPem vide   : le serveur génère la paire de clés (pratique pour la démo, renvoyée une seule fois).
 */
public record IssueRequest(
        @NotBlank @Size(max = 64) @Pattern(regexp = "[\\p{L}0-9 .*_-]+") String commonName,
        List<@Pattern(regexp = "^(\\*\\.)?[a-zA-Z0-9]([a-zA-Z0-9-]*[a-zA-Z0-9])?(\\.[a-zA-Z0-9]([a-zA-Z0-9-]*[a-zA-Z0-9])?)*$") String> dnsNames,
        @NotNull CertificateProfile profile,
        KeyAlgorithm keyAlgorithm,
        @Min(1) @Max(825) int validityDays,
        @Size(max = 20000) String csrPem) { }
