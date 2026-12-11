package fr.portfolio.qpki.sign;

import fr.portfolio.qpki.ca.CaService;
import fr.portfolio.qpki.ca.CertificateAuthority;
import fr.portfolio.qpki.ca.CertificateProfile;
import fr.portfolio.qpki.cert.CertStatus;
import fr.portfolio.qpki.cert.CertificateService;
import fr.portfolio.qpki.crypto.KeyAlgorithm;
import java.security.KeyPair;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.util.*;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.jcajce.JcaCertStore;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cms.*;
import org.bouncycastle.cms.jcajce.JcaSignerInfoGeneratorBuilder;
import org.bouncycastle.cms.jcajce.JcaSimpleSignerInfoVerifierBuilder;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.operator.jcajce.JcaDigestCalculatorProviderBuilder;
import org.bouncycastle.util.encoders.Hex;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.context.event.ApplicationReadyEvent;
import org.springframework.context.event.EventListener;
import org.springframework.stereotype.Service;

/**
 * Signature électronique de documents au format CMS / PKCS#7 détaché (fichier .p7s),
 * avec un certificat ECDSA ou ML-DSA émis par la PKI.
 */
@Service
public class SigningService {

    private static final Logger log = LoggerFactory.getLogger(SigningService.class);

    private record Signer(PrivateKey key, X509Certificate cert, KeyAlgorithm alg, CertificateAuthority ca) { }

    private final CaService caService;
    private final CertificateService certificates;
    private final Map<String, Signer> signers = new HashMap<>();

    public SigningService(CaService caService, CertificateService certificates) {
        this.caService = caService;
        this.certificates = certificates;
    }

    @EventListener(ApplicationReadyEvent.class)
    public void initSigners() throws Exception {
        for (CertificateAuthority ca : caService.all()) {
            String alias = ca.id() + "-docsign";
            KeyAlgorithm alg = ca.family() == KeyAlgorithm.Family.PQC ? KeyAlgorithm.ML_DSA_65
                    : KeyAlgorithm.ECDSA_P256;
            if (caService.hasEntry(alias) && certificates.findBySerial(caService.loadCert(alias).getSerialNumber())
                    .isPresent()) {
                signers.put(ca.id(), new Signer(caService.loadKey(alias), caService.loadCert(alias), alg, ca));
                continue;
            }
            KeyPair kp = alg.generateKeyPair();
            X509Certificate cert = certificates.issueAndRecord(ca, kp.getPublic(), alg,
                    "Service de signature " + ca.id().toUpperCase(), List.of(), CertificateProfile.DOCUMENT_SIGNING,
                    365, "système", true);
            caService.store(alias, kp.getPrivate(), new Certificate[] {cert, ca.intermediate(), ca.root()});
            signers.put(ca.id(), new Signer(kp.getPrivate(), cert, alg, ca));
            log.info("Certificat de signature de documents créé pour l'AC {}", ca.id());
        }
    }

    public SignResult sign(byte[] document, String caId) {
        Signer s = Optional.ofNullable(signers.get(caId))
                .orElseThrow(() -> new IllegalArgumentException("AC inconnue : " + caId));
        try {
            long start = System.nanoTime();
            ContentSigner contentSigner = new JcaContentSignerBuilder(s.alg().getSignatureAlgorithm())
                    .setProvider("BC").build(s.key());
            CMSSignedDataGenerator gen = new CMSSignedDataGenerator();
            gen.addSignerInfoGenerator(new JcaSignerInfoGeneratorBuilder(
                    new JcaDigestCalculatorProviderBuilder().setProvider("BC").build()).build(contentSigner, s.cert()));
            gen.addCertificates(new JcaCertStore(List.of(s.cert(), s.ca().intermediate())));
            CMSSignedData signed = gen.generate(new CMSProcessableByteArray(document), false); // détaché
            double ms = (System.nanoTime() - start) / 1_000_000.0;

            byte[] p7s = signed.getEncoded();
            int sigLen = signed.getSignerInfos().getSigners().iterator().next().getSignature().length;
            return new SignResult(caId, s.alg().getLabel(), s.cert().getSubjectX500Principal().getName(),
                    sha256(document), sigLen, p7s.length, Math.round(ms * 100) / 100.0,
                    Base64.getEncoder().encodeToString(p7s));
        } catch (Exception e) {
            throw new IllegalStateException("Signature impossible", e);
        }
    }

    public VerifyResult verify(byte[] document, byte[] p7s) {
        List<String> details = new ArrayList<>();
        try {
            CMSSignedData signed = new CMSSignedData(new CMSProcessableByteArray(document), p7s);
            SignerInformation signer = signed.getSignerInfos().getSigners().iterator().next();
            @SuppressWarnings("unchecked")
            Collection<X509CertificateHolder> matches = signed.getCertificates().getMatches(signer.getSID());
            if (matches.isEmpty()) {
                return new VerifyResult(false, false, false, false, false, null, null, null,
                        List.of("Certificat du signataire absent du fichier .p7s"));
            }
            X509Certificate cert = new JcaX509CertificateConverter().setProvider("BC")
                    .getCertificate(matches.iterator().next());

            // 1. Intégrité + authenticité : la signature correspond-elle au document ?
            boolean sigOk;
            try {
                sigOk = signer.verify(new JcaSimpleSignerInfoVerifierBuilder().setProvider("BC").build(cert));
            } catch (CMSSignerDigestMismatchException e) {
                sigOk = false; // l'empreinte du document ne correspond pas : il a été modifié
            }
            details.add(sigOk ? "✔ Signature mathématiquement valide : document intact"
                              : "✘ Signature invalide : document modifié ou mauvaise signature");

            // 2. Confiance : le certificat a-t-il été émis par une de nos AC ?
            CertificateAuthority issuer = null;
            for (CertificateAuthority ca : caService.all()) {
                if (cert.getIssuerX500Principal().equals(ca.intermediate().getSubjectX500Principal())) {
                    try {
                        cert.verify(ca.intermediate().getPublicKey(), "BC");
                        issuer = ca;
                    } catch (Exception ignored) {
                        // signature du certificat invalide
                    }
                }
            }
            details.add(issuer != null ? "✔ Chaîne de confiance : émis par " + issuer.name()
                                       : "✘ Certificat non émis par cette PKI");

            // 3. Statut : révoqué ? expiré ?
            boolean revoked = certificates.findBySerial(cert.getSerialNumber())
                    .map(c -> c.getStatus() == CertStatus.REVOKED).orElse(false);
            boolean expired = cert.getNotAfter().before(new Date());
            details.add(revoked ? "✘ Certificat du signataire RÉVOQUÉ" : "✔ Certificat non révoqué");
            details.add(expired ? "✘ Certificat expiré" : "✔ Certificat en cours de validité");

            String alg = KeyAlgorithm.fromPublicKey(cert.getPublicKey()).getLabel();
            boolean valid = sigOk && issuer != null && !revoked && !expired;
            return new VerifyResult(valid, sigOk, issuer != null, revoked, expired,
                    cert.getSubjectX500Principal().getName(), alg, issuer == null ? null : issuer.id(), details);
        } catch (Exception e) {
            details.add("✘ Fichier de signature illisible : " + e.getMessage());
            return new VerifyResult(false, false, false, false, false, null, null, null, details);
        }
    }

    private static String sha256(byte[] data) throws Exception {
        return Hex.toHexString(MessageDigest.getInstance("SHA-256").digest(data));
    }
}
