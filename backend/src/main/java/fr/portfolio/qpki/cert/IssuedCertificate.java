package fr.portfolio.qpki.cert;

import com.fasterxml.jackson.annotation.JsonIgnore;
import fr.portfolio.qpki.ca.CertificateProfile;
import fr.portfolio.qpki.crypto.KeyAlgorithm;
import jakarta.persistence.*;
import java.time.Instant;
import java.time.temporal.ChronoUnit;

/** Registre des certificats émis (l'équivalent de la base d'une AC). */
@Entity
@Table(name = "certificates", indexes = {
        @Index(columnList = "serialNumber", unique = true),
        @Index(columnList = "notAfter")})
public class IssuedCertificate {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(nullable = false, length = 64)
    private String serialNumber; // hexadécimal

    @Column(nullable = false, length = 200)
    private String commonName;

    @Column(nullable = false, length = 400)
    private String subjectDn;

    @Column(length = 1000)
    private String dnsNames;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false, length = 30)
    private CertificateProfile profile;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false, length = 30)
    private KeyAlgorithm keyAlgorithm;

    @Column(nullable = false, length = 20)
    private String caId;

    @Column(nullable = false)
    private Instant notBefore;

    @Column(nullable = false)
    private Instant notAfter;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false, length = 10)
    private CertStatus status = CertStatus.VALID;

    private Instant revokedAt;

    @Enumerated(EnumType.STRING)
    @Column(length = 30)
    private RevocationReason revocationReason;

    @Column(nullable = false, length = 120)
    private String requestedBy;

    @Column(nullable = false)
    private boolean keyGeneratedByServer;

    @Lob
    @JsonIgnore
    @Column(nullable = false)
    private String pem;

    protected IssuedCertificate() { }

    public IssuedCertificate(String serialNumber, String commonName, String subjectDn, String dnsNames,
                             CertificateProfile profile, KeyAlgorithm keyAlgorithm, String caId,
                             Instant notBefore, Instant notAfter, String requestedBy,
                             boolean keyGeneratedByServer, String pem) {
        this.serialNumber = serialNumber;
        this.commonName = commonName;
        this.subjectDn = subjectDn;
        this.dnsNames = dnsNames;
        this.profile = profile;
        this.keyAlgorithm = keyAlgorithm;
        this.caId = caId;
        this.notBefore = notBefore;
        this.notAfter = notAfter;
        this.requestedBy = requestedBy;
        this.keyGeneratedByServer = keyGeneratedByServer;
        this.pem = pem;
    }

    public void revoke(RevocationReason reason) {
        this.status = CertStatus.REVOKED;
        this.revokedAt = Instant.now();
        this.revocationReason = reason;
    }

    /** Nombre de jours avant expiration (négatif si expiré). */
    public long getDaysLeft() {
        return ChronoUnit.DAYS.between(Instant.now(), notAfter);
    }

    public boolean isExpired() {
        return Instant.now().isAfter(notAfter);
    }

    public Long getId() { return id; }
    public String getSerialNumber() { return serialNumber; }
    public String getCommonName() { return commonName; }
    public String getSubjectDn() { return subjectDn; }
    public String getDnsNames() { return dnsNames; }
    public CertificateProfile getProfile() { return profile; }
    public KeyAlgorithm getKeyAlgorithm() { return keyAlgorithm; }
    public String getCaId() { return caId; }
    public Instant getNotBefore() { return notBefore; }
    public Instant getNotAfter() { return notAfter; }
    public CertStatus getStatus() { return status; }
    public Instant getRevokedAt() { return revokedAt; }
    public RevocationReason getRevocationReason() { return revocationReason; }
    public String getRequestedBy() { return requestedBy; }
    public boolean isKeyGeneratedByServer() { return keyGeneratedByServer; }
    public String getPem() { return pem; }
}
