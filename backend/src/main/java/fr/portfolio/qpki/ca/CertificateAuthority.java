package fr.portfolio.qpki.ca;

import fr.portfolio.qpki.crypto.KeyAlgorithm;
import java.security.PrivateKey;
import java.security.cert.X509Certificate;

/**
 * Une chaîne d'autorités de certification : racine (hors ligne) → intermédiaire (émettrice).
 * Seule la clé privée de l'AC intermédiaire est conservée : la clé racine est détruite après
 * avoir signé l'intermédiaire, comme une "offline root" dans une vraie PKI.
 */
public record CertificateAuthority(
        String id,
        String name,
        KeyAlgorithm.Family family,
        KeyAlgorithm algorithm,
        X509Certificate root,
        X509Certificate intermediate,
        PrivateKey signingKey) { }
