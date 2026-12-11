package fr.portfolio.qpki.cert;

import fr.portfolio.qpki.ca.CaService;
import fr.portfolio.qpki.ca.CertificateAuthority;
import fr.portfolio.qpki.ca.CertificateProfile;
import fr.portfolio.qpki.config.PkiProperties;
import fr.portfolio.qpki.crypto.KeyAlgorithm;
import fr.portfolio.qpki.crypto.Pem;
import java.math.BigInteger;
import java.security.KeyPair;
import java.security.PublicKey;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.time.Instant;
import java.util.*;
import java.util.stream.Collectors;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.operator.jcajce.JcaContentVerifierProviderBuilder;
import org.bouncycastle.pkcs.PKCS10CertificationRequest;
import org.bouncycastle.pkcs.jcajce.JcaPKCS10CertificationRequest;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpStatus;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

@Service
public class CertificateService {

    private static final Logger log = LoggerFactory.getLogger(CertificateService.class);

    private final CaService caService;
    private final IssuedCertificateRepository repository;
    private final PkiProperties props;

    public CertificateService(CaService caService, IssuedCertificateRepository repository, PkiProperties props) {
        this.caService = caService;
        this.repository = repository;
        this.props = props;
    }

    @Transactional
    public IssueResponse issue(IssueRequest req, String requestedBy) {
        PublicKey publicKey;
        String privateKeyPem = null;
        KeyAlgorithm alg;

        if (req.csrPem() != null && !req.csrPem().isBlank()) {
            PKCS10CertificationRequest csr = Pem.readCsr(req.csrPem());
            try {
                JcaPKCS10CertificationRequest jcsr = new JcaPKCS10CertificationRequest(csr).setProvider("BC");
                publicKey = jcsr.getPublicKey();
                // Preuve de possession : la CSR doit être signée par la clé privée correspondante
                if (!csr.isSignatureValid(new JcaContentVerifierProviderBuilder().setProvider("BC").build(publicKey))) {
                    throw new IllegalArgumentException("Signature de la CSR invalide (preuve de possession échouée)");
                }
            } catch (IllegalArgumentException e) {
                throw e;
            } catch (Exception e) {
                throw new IllegalArgumentException("CSR invalide : " + e.getMessage(), e);
            }
            alg = KeyAlgorithm.fromPublicKey(publicKey);
        } else {
            alg = req.keyAlgorithm() != null ? req.keyAlgorithm() : KeyAlgorithm.ECDSA_P256;
            KeyPair kp = alg.generateKeyPair();
            publicKey = kp.getPublic();
            privateKeyPem = Pem.write(kp.getPrivate());
        }

        CertificateAuthority ca = caService.forFamily(alg.getFamily());
        X509Certificate cert = issueAndRecord(ca, publicKey, alg, req.commonName(), req.dnsNames(),
                req.profile(), req.validityDays(), requestedBy, privateKeyPem != null);
        IssuedCertificate saved = repository.findBySerialNumber(cert.getSerialNumber().toString(16)).orElseThrow();
        return new IssueResponse(saved, Pem.write(cert), chainPem(ca), privateKeyPem);
    }

    /** Émet et enregistre dans le registre (utilisé aussi pour les certificats internes). */
    @Transactional
    public X509Certificate issueAndRecord(CertificateAuthority ca, PublicKey publicKey, KeyAlgorithm alg,
                                          String commonName, List<String> dnsNames, CertificateProfile profile,
                                          int validityDays, String requestedBy, boolean serverKey) {
        X500Name subject = caService.subject(commonName);
        X509Certificate cert = caService.issue(ca, publicKey, subject, dnsNames, profile, validityDays);
        repository.save(new IssuedCertificate(cert.getSerialNumber().toString(16), commonName, subject.toString(),
                dnsNames == null ? null : String.join(",", dnsNames), profile, alg, ca.id(),
                cert.getNotBefore().toInstant(), cert.getNotAfter().toInstant(), requestedBy, serverKey,
                Pem.write(cert)));
        log.info("Certificat émis : CN={} serial={} alg={} ca={}", commonName, cert.getSerialNumber().toString(16),
                alg, ca.id());
        return cert;
    }

    public List<IssuedCertificate> list() {
        return repository.findAllByOrderByIdDesc();
    }

    public IssuedCertificate get(Long id) {
        return repository.findById(id).orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND));
    }

    public Optional<IssuedCertificate> findBySerial(BigInteger serial) {
        return repository.findBySerialNumber(serial.toString(16));
    }

    @Transactional
    public IssuedCertificate revoke(Long id, RevocationReason reason) {
        IssuedCertificate c = get(id);
        if (c.getStatus() == CertStatus.REVOKED) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "Certificat déjà révoqué");
        }
        c.revoke(reason == null ? RevocationReason.UNSPECIFIED : reason);
        log.warn("Certificat révoqué : CN={} serial={} motif={}", c.getCommonName(), c.getSerialNumber(),
                c.getRevocationReason());
        return repository.save(c);
    }

    public List<IssuedCertificate> revokedFor(String caId) {
        return repository.findByCaIdAndStatus(caId, CertStatus.REVOKED);
    }

    public PkiStats stats() {
        List<IssuedCertificate> all = repository.findAll();
        int warn = props.expiryWarningDays();
        long valid = all.stream().filter(c -> c.getStatus() == CertStatus.VALID && !c.isExpired()).count();
        long revoked = all.stream().filter(c -> c.getStatus() == CertStatus.REVOKED).count();
        long expired = all.stream().filter(c -> c.getStatus() == CertStatus.VALID && c.isExpired()).count();
        long soon = all.stream().filter(c -> c.getStatus() == CertStatus.VALID && !c.isExpired()
                && c.getDaysLeft() <= warn).count();
        long pqc = all.stream().filter(c -> c.getKeyAlgorithm().getFamily() == KeyAlgorithm.Family.PQC).count();
        Map<String, Long> byAlg = all.stream().collect(Collectors.groupingBy(c -> c.getKeyAlgorithm().name(),
                TreeMap::new, Collectors.counting()));
        return new PkiStats(all.size(), valid, revoked, expired, soon, pqc, byAlg, warn);
    }

    public String chainPem(CertificateAuthority ca) {
        return Pem.write(ca.intermediate()) + Pem.write(ca.root());
    }

    /** Surveillance quotidienne des expirations (à brancher plus tard sur Azure Monitor). */
    @Scheduled(cron = "0 0 7 * * *")
    public void checkExpirations() {
        Instant now = Instant.now();
        repository.findByStatusAndNotAfterBetween(CertStatus.VALID, now,
                        now.plus(Duration.ofDays(props.expiryWarningDays())))
                .forEach(c -> log.warn("ALERTE EXPIRATION : CN={} serial={} expire dans {} jours",
                        c.getCommonName(), c.getSerialNumber(), c.getDaysLeft()));
    }
}
