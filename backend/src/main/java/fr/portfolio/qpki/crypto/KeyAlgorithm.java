package fr.portfolio.qpki.crypto;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PublicKey;
import java.security.spec.AlgorithmParameterSpec;
import java.security.spec.ECGenParameterSpec;
import org.bouncycastle.jcajce.spec.MLDSAParameterSpec;
import org.bouncycastle.jcajce.spec.SLHDSAParameterSpec;

/**
 * Algorithmes de signature supportés.
 * <ul>
 *   <li>CLASSIC : RSA, ECDSA, Ed25519 — cassables par un ordinateur quantique (algorithme de Shor)</li>
 *   <li>PQC : ML-DSA (FIPS 204, ex-Dilithium) et SLH-DSA (FIPS 205, ex-SPHINCS+) — résistants au quantique</li>
 * </ul>
 */
public enum KeyAlgorithm {
    RSA_3072(Family.CLASSIC, "RSA", "SHA256withRSA", "RSA 3072", null),
    ECDSA_P256(Family.CLASSIC, "EC", "SHA256withECDSA", "ECDSA P-256", new ECGenParameterSpec("secp256r1")),
    ECDSA_P384(Family.CLASSIC, "EC", "SHA384withECDSA", "ECDSA P-384", new ECGenParameterSpec("secp384r1")),
    ED25519(Family.CLASSIC, "Ed25519", "Ed25519", "Ed25519", null),
    ML_DSA_44(Family.PQC, "ML-DSA", "ML-DSA-44", "ML-DSA-44 (FIPS 204, niveau 2)", MLDSAParameterSpec.ml_dsa_44),
    ML_DSA_65(Family.PQC, "ML-DSA", "ML-DSA-65", "ML-DSA-65 (FIPS 204, niveau 3)", MLDSAParameterSpec.ml_dsa_65),
    ML_DSA_87(Family.PQC, "ML-DSA", "ML-DSA-87", "ML-DSA-87 (FIPS 204, niveau 5)", MLDSAParameterSpec.ml_dsa_87),
    SLH_DSA_128F(Family.PQC, "SLH-DSA", "SLH-DSA-SHA2-128F", "SLH-DSA-SHA2-128f (FIPS 205)",
            SLHDSAParameterSpec.slh_dsa_sha2_128f);

    public enum Family { CLASSIC, PQC }

    private final Family family;
    private final String keyAlgorithm;
    private final String signatureAlgorithm;
    private final String label;
    private final AlgorithmParameterSpec spec;

    KeyAlgorithm(Family family, String keyAlgorithm, String signatureAlgorithm, String label,
                 AlgorithmParameterSpec spec) {
        this.family = family;
        this.keyAlgorithm = keyAlgorithm;
        this.signatureAlgorithm = signatureAlgorithm;
        this.label = label;
        this.spec = spec;
    }

    public KeyPair generateKeyPair() {
        try {
            KeyPairGenerator kpg = KeyPairGenerator.getInstance(keyAlgorithm, "BC");
            if (spec != null) {
                kpg.initialize(spec);
            } else if (this == RSA_3072) {
                kpg.initialize(3072);
            }
            return kpg.generateKeyPair();
        } catch (Exception e) {
            throw new IllegalStateException("Génération de clé impossible : " + this, e);
        }
    }

    /** Déduit l'algorithme à partir d'une clé publique (ex : clé contenue dans une CSR). */
    public static KeyAlgorithm fromPublicKey(PublicKey key) {
        String alg = key.getAlgorithm().toUpperCase();
        if (alg.startsWith("ML-DSA")) {
            if (alg.contains("44")) return ML_DSA_44;
            if (alg.contains("87")) return ML_DSA_87;
            return ML_DSA_65;
        }
        if (alg.startsWith("SLH-DSA")) return SLH_DSA_128F;
        if (alg.equals("ED25519")) return ED25519;
        if (alg.equals("RSA")) return RSA_3072;
        if (alg.equals("EC") || alg.equals("ECDSA")) {
            return key.getEncoded().length > 100 ? ECDSA_P384 : ECDSA_P256;
        }
        throw new IllegalArgumentException("Algorithme de clé non supporté : " + key.getAlgorithm());
    }

    public Family getFamily() { return family; }
    public String getKeyAlgorithm() { return keyAlgorithm; }
    public String getSignatureAlgorithm() { return signatureAlgorithm; }
    public String getLabel() { return label; }
}
