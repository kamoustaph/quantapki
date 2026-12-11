package fr.portfolio.qpki.ca;

import org.bouncycastle.asn1.x509.KeyPurposeId;
import org.bouncycastle.asn1.x509.KeyUsage;

/** Profils de certificats : chaque usage a ses propres extensions KeyUsage / ExtendedKeyUsage. */
public enum CertificateProfile {
    TLS_SERVER("Serveur TLS", KeyUsage.digitalSignature, KeyPurposeId.id_kp_serverAuth),
    TLS_CLIENT("Client TLS (mTLS)", KeyUsage.digitalSignature, KeyPurposeId.id_kp_clientAuth),
    CODE_SIGNING("Signature de code", KeyUsage.digitalSignature, KeyPurposeId.id_kp_codeSigning),
    DOCUMENT_SIGNING("Signature de documents", KeyUsage.digitalSignature | KeyUsage.nonRepudiation,
            KeyPurposeId.id_kp_emailProtection);

    private final String label;
    private final int keyUsage;
    private final KeyPurposeId extendedKeyUsage;

    CertificateProfile(String label, int keyUsage, KeyPurposeId extendedKeyUsage) {
        this.label = label;
        this.keyUsage = keyUsage;
        this.extendedKeyUsage = extendedKeyUsage;
    }

    public String getLabel() { return label; }
    public int getKeyUsage() { return keyUsage; }
    public KeyPurposeId getExtendedKeyUsage() { return extendedKeyUsage; }
}
