package fr.portfolio.qpki.ca;

import fr.portfolio.qpki.config.PkiProperties;
import fr.portfolio.qpki.crypto.KeyAlgorithm;
import jakarta.annotation.PostConstruct;
import java.io.InputStream;
import java.io.OutputStream;
import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.time.Instant;
import java.util.Collection;
import java.util.Date;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x500.X500NameBuilder;
import org.bouncycastle.asn1.x500.style.BCStyle;
import org.bouncycastle.asn1.x509.*;
import org.bouncycastle.cert.X509v3CertificateBuilder;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509ExtensionUtils;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;

/**
 * Gère les autorités de certification et fabrique les certificats X.509.
 *
 * Deux chaînes cohabitent (stratégie de migration "dual PKI") :
 *   - classic : racine ECDSA P-384 → intermédiaire ECDSA P-384
 *   - pqc     : racine ML-DSA-87   → intermédiaire ML-DSA-65
 */
@Service
public class CaService {

    private static final Logger log = LoggerFactory.getLogger(CaService.class);
    private static final SecureRandom RANDOM = new SecureRandom();

    private final PkiProperties props;
    private final Map<String, CertificateAuthority> cas = new LinkedHashMap<>();
    private KeyStore keyStore;
    private Path keyStorePath;

    public CaService(PkiProperties props) {
        this.props = props;
    }

    @PostConstruct
    void init() throws Exception {
        Path dir = Path.of(props.dataDir());
        Files.createDirectories(dir);
        keyStorePath = dir.resolve("ca-keystore.p12");
        keyStore = KeyStore.getInstance("PKCS12", "BC");
        if (Files.exists(keyStorePath)) {
            try (InputStream in = Files.newInputStream(keyStorePath)) {
                keyStore.load(in, password());
            }
        } else {
            keyStore.load(null, null);
        }

        loadOrCreate("classic", "AC classique (ECDSA)", KeyAlgorithm.ECDSA_P384, KeyAlgorithm.ECDSA_P384);
        loadOrCreate("pqc", "AC post-quantique (ML-DSA)", KeyAlgorithm.ML_DSA_87, KeyAlgorithm.ML_DSA_65);
    }

    public Collection<CertificateAuthority> all() {
        return cas.values();
    }

    public CertificateAuthority get(String id) {
        CertificateAuthority ca = cas.get(id);
        if (ca == null) {
            throw new IllegalArgumentException("AC inconnue : " + id);
        }
        return ca;
    }

    /** L'AC émettrice dépend de la famille de la clé du certificat demandé. */
    public CertificateAuthority forFamily(KeyAlgorithm.Family family) {
        return family == KeyAlgorithm.Family.PQC ? get("pqc") : get("classic");
    }

    /** Émet un certificat d'entité finale signé par l'AC intermédiaire. */
    public X509Certificate issue(CertificateAuthority ca, PublicKey subjectKey, X500Name subject,
                                 List<String> dnsNames, CertificateProfile profile, int validityDays) {
        try {
            Instant now = Instant.now();
            X509v3CertificateBuilder b = new JcaX509v3CertificateBuilder(
                    ca.intermediate(), newSerial(),
                    Date.from(now.minus(Duration.ofMinutes(5))), Date.from(now.plus(Duration.ofDays(validityDays))),
                    subject, subjectKey);
            JcaX509ExtensionUtils ext = new JcaX509ExtensionUtils();
            b.addExtension(Extension.basicConstraints, true, new BasicConstraints(false));
            b.addExtension(Extension.keyUsage, true, new KeyUsage(profile.getKeyUsage()));
            b.addExtension(Extension.extendedKeyUsage, false, new ExtendedKeyUsage(profile.getExtendedKeyUsage()));
            b.addExtension(Extension.subjectKeyIdentifier, false, ext.createSubjectKeyIdentifier(subjectKey));
            b.addExtension(Extension.authorityKeyIdentifier, false,
                    ext.createAuthorityKeyIdentifier(ca.intermediate()));
            if (dnsNames != null && !dnsNames.isEmpty()) {
                GeneralName[] names = dnsNames.stream()
                        .map(n -> new GeneralName(GeneralName.dNSName, n)).toArray(GeneralName[]::new);
                b.addExtension(Extension.subjectAlternativeName, false, new GeneralNames(names));
            }
            // Où vérifier la révocation : CRL et OCSP (points de distribution publics)
            String base = props.publicUrl() + "/pki/" + ca.id();
            b.addExtension(Extension.cRLDistributionPoints, false, new CRLDistPoint(new DistributionPoint[] {
                    new DistributionPoint(new DistributionPointName(new GeneralNames(
                            new GeneralName(GeneralName.uniformResourceIdentifier, base + "/crl"))), null, null)}));
            b.addExtension(Extension.authorityInfoAccess, false, new AuthorityInformationAccess(new AccessDescription[] {
                    new AccessDescription(AccessDescription.id_ad_ocsp,
                            new GeneralName(GeneralName.uniformResourceIdentifier, base + "/ocsp")),
                    new AccessDescription(AccessDescription.id_ad_caIssuers,
                            new GeneralName(GeneralName.uniformResourceIdentifier, base + "/ca.crt"))}));
            return sign(b, ca.signingKey(), ca.algorithm());
        } catch (Exception e) {
            throw new IllegalStateException("Émission du certificat impossible", e);
        }
    }

    public X500Name subject(String commonName) {
        return new X500NameBuilder(BCStyle.INSTANCE)
                .addRDN(BCStyle.C, "FR")
                .addRDN(BCStyle.O, props.organization())
                .addRDN(BCStyle.CN, commonName)
                .build();
    }

    // ------------------------------------------------------------------ magasin de clés

    public boolean hasEntry(String alias) throws Exception {
        return keyStore.containsAlias(alias);
    }

    public PrivateKey loadKey(String alias) throws Exception {
        return (PrivateKey) keyStore.getKey(alias, password());
    }

    public X509Certificate loadCert(String alias) throws Exception {
        return (X509Certificate) keyStore.getCertificate(alias);
    }

    public synchronized void store(String alias, PrivateKey key, Certificate[] chain) throws Exception {
        keyStore.setKeyEntry(alias, key, password(), chain);
        Path tmp = keyStorePath.resolveSibling(keyStorePath.getFileName() + ".tmp");
        try (OutputStream out = Files.newOutputStream(tmp)) {
            keyStore.store(out, password());
        }
        Files.move(tmp, keyStorePath, java.nio.file.StandardCopyOption.REPLACE_EXISTING,
                java.nio.file.StandardCopyOption.ATOMIC_MOVE);
    }

    // ------------------------------------------------------------------ création des AC

    private void loadOrCreate(String id, String name, KeyAlgorithm rootAlg, KeyAlgorithm intAlg) throws Exception {
        if (keyStore.containsAlias(id)) {
            Certificate[] chain = keyStore.getCertificateChain(id);
            cas.put(id, new CertificateAuthority(id, name, intAlg.getFamily(), intAlg,
                    (X509Certificate) chain[1], (X509Certificate) chain[0], loadKey(id)));
            log.info("AC '{}' chargée depuis le magasin de clés", id);
            return;
        }
        log.info("Création de l'AC '{}' : racine {} → intermédiaire {}", id, rootAlg, intAlg);
        KeyPair rootKp = rootAlg.generateKeyPair();
        X500Name rootDn = subject("QuantaPKI Root CA - " + id.toUpperCase());
        X509Certificate root = caCert(rootDn, rootKp.getPublic(), rootDn, rootKp.getPrivate(), rootAlg,
                null, 20 * 365, -1);

        KeyPair intKp = intAlg.generateKeyPair();
        X500Name intDn = subject("QuantaPKI Issuing CA - " + id.toUpperCase());
        X509Certificate intermediate = caCert(intDn, intKp.getPublic(), rootDn, rootKp.getPrivate(), rootAlg,
                root, 10 * 365, 0);
        // La clé privée racine n'est JAMAIS stockée : elle sort de la mémoire à la fin de cette méthode.

        store(id, intKp.getPrivate(), new Certificate[] {intermediate, root});
        cas.put(id, new CertificateAuthority(id, name, intAlg.getFamily(), intAlg, root, intermediate,
                intKp.getPrivate()));
    }

    private X509Certificate caCert(X500Name subject, PublicKey key, X500Name issuer, PrivateKey issuerKey,
                                   KeyAlgorithm issuerAlg, X509Certificate issuerCert, int days,
                                   int pathLen) throws Exception {
        Instant now = Instant.now();
        X509v3CertificateBuilder b = new JcaX509v3CertificateBuilder(issuer, newSerial(),
                Date.from(now.minus(Duration.ofMinutes(5))), Date.from(now.plus(Duration.ofDays(days))), subject, key);
        JcaX509ExtensionUtils ext = new JcaX509ExtensionUtils();
        b.addExtension(Extension.basicConstraints, true,
                pathLen < 0 ? new BasicConstraints(true) : new BasicConstraints(pathLen));
        b.addExtension(Extension.keyUsage, true, new KeyUsage(KeyUsage.keyCertSign | KeyUsage.cRLSign));
        b.addExtension(Extension.subjectKeyIdentifier, false, ext.createSubjectKeyIdentifier(key));
        if (issuerCert != null) {
            b.addExtension(Extension.authorityKeyIdentifier, false, ext.createAuthorityKeyIdentifier(issuerCert));
        }
        return sign(b, issuerKey, issuerAlg);
    }

    private static X509Certificate sign(X509v3CertificateBuilder b, PrivateKey key, KeyAlgorithm alg)
            throws Exception {
        ContentSigner signer = new JcaContentSignerBuilder(alg.getSignatureAlgorithm()).setProvider("BC").build(key);
        return new JcaX509CertificateConverter().setProvider("BC").getCertificate(b.build(signer));
    }

    public static ContentSigner signer(CertificateAuthority ca) throws Exception {
        return new JcaContentSignerBuilder(ca.algorithm().getSignatureAlgorithm()).setProvider("BC")
                .build(ca.signingKey());
    }

    private static BigInteger newSerial() {
        return new BigInteger(127, RANDOM); // 16 octets aléatoires, positif (RFC 5280)
    }

    private char[] password() {
        return props.keystorePassword().toCharArray();
    }
}
