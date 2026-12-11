package fr.portfolio.qpki.cert;

import fr.portfolio.qpki.ca.CaService;
import fr.portfolio.qpki.ca.CertificateAuthority;
import java.math.BigInteger;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Date;
import java.util.List;
import java.util.Optional;
import org.bouncycastle.asn1.x509.CRLNumber;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.cert.X509CRLHolder;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.X509v2CRLBuilder;
import org.bouncycastle.cert.jcajce.JcaX509CertificateHolder;
import org.bouncycastle.cert.jcajce.JcaX509ExtensionUtils;
import org.bouncycastle.cert.jcajce.JcaX509v2CRLBuilder;
import org.bouncycastle.cert.ocsp.*;
import org.bouncycastle.operator.DigestCalculatorProvider;
import org.bouncycastle.operator.jcajce.JcaDigestCalculatorProviderBuilder;
import org.springframework.stereotype.Service;

/**
 * Publication de l'état de révocation, les deux mécanismes standards :
 *  - CRL  (RFC 5280) : liste signée de tous les numéros de série révoqués ;
 *  - OCSP (RFC 6960) : réponse signée, à la demande, pour un certificat précis.
 */
@Service
public class RevocationService {

    private final CaService caService;
    private final CertificateService certificates;

    public RevocationService(CaService caService, CertificateService certificates) {
        this.caService = caService;
        this.certificates = certificates;
    }

    public byte[] crl(String caId) {
        try {
            CertificateAuthority ca = caService.get(caId);
            Instant now = Instant.now();
            X509v2CRLBuilder b = new JcaX509v2CRLBuilder(ca.intermediate(), Date.from(now));
            b.setNextUpdate(Date.from(now.plus(Duration.ofHours(24))));
            for (IssuedCertificate c : certificates.revokedFor(caId)) {
                b.addCRLEntry(new BigInteger(c.getSerialNumber(), 16), Date.from(c.getRevokedAt()),
                        c.getRevocationReason().code());
            }
            b.addExtension(Extension.authorityKeyIdentifier, false,
                    new JcaX509ExtensionUtils().createAuthorityKeyIdentifier(ca.intermediate()));
            b.addExtension(Extension.cRLNumber, false, new CRLNumber(BigInteger.valueOf(now.getEpochSecond())));
            X509CRLHolder crl = b.build(CaService.signer(ca));
            return crl.getEncoded();
        } catch (IllegalArgumentException e) {
            throw e;
        } catch (Exception e) {
            throw new IllegalStateException("Génération de la CRL impossible", e);
        }
    }

    public byte[] ocsp(String caId, byte[] requestDer) {
        try {
            CertificateAuthority ca = caService.get(caId);
            OCSPReq request = new OCSPReq(requestDer);
            DigestCalculatorProvider digests = new JcaDigestCalculatorProviderBuilder().setProvider("BC").build();
            X509CertificateHolder issuer = new JcaX509CertificateHolder(ca.intermediate());

            BasicOCSPRespBuilder builder = new BasicOCSPRespBuilder(
                    new RespID(issuer.getSubject())); // l'AC répond elle-même (CA-designated responder)
            Date now = new Date();
            Date next = Date.from(Instant.now().plus(Duration.ofHours(1)));

            for (Req req : request.getRequestList()) {
                CertificateID id = req.getCertID();
                CertificateStatus status;
                // On vérifie que la question porte bien sur un certificat de CETTE AC
                if (!id.matchesIssuer(issuer, digests)) {
                    status = new UnknownStatus();
                } else {
                    Optional<IssuedCertificate> found = certificates.findBySerial(id.getSerialNumber());
                    if (found.isEmpty()) {
                        status = new UnknownStatus();
                    } else if (found.get().getStatus() == CertStatus.REVOKED) {
                        status = new RevokedStatus(Date.from(found.get().getRevokedAt()),
                                found.get().getRevocationReason().code());
                    } else {
                        status = CertificateStatus.GOOD;
                    }
                }
                builder.addResponse(id, status, now, next, null);
            }
            Extension nonce = request.getExtension(org.bouncycastle.asn1.ocsp.OCSPObjectIdentifiers.id_pkix_ocsp_nonce);
            if (nonce != null) {
                builder.setResponseExtensions(new org.bouncycastle.asn1.x509.Extensions(nonce)); // anti-rejeu
            }
            BasicOCSPResp basic = builder.build(CaService.signer(ca), new X509CertificateHolder[] {issuer}, now);
            return new OCSPRespBuilder().build(OCSPRespBuilder.SUCCESSFUL, basic).getEncoded();
        } catch (IllegalArgumentException e) {
            throw e;
        } catch (Exception e) {
            try {
                return new OCSPRespBuilder().build(OCSPRespBuilder.MALFORMED_REQUEST, null).getEncoded();
            } catch (Exception ex) {
                throw new IllegalStateException(ex);
            }
        }
    }

    /** Petit utilitaire pour la démo : construit une requête OCSP pour un certificat de la PKI. */
    public byte[] buildOcspRequest(String caId, BigInteger serial) throws Exception {
        CertificateAuthority ca = caService.get(caId);
        DigestCalculatorProvider digests = new JcaDigestCalculatorProviderBuilder().setProvider("BC").build();
        CertificateID id = new CertificateID(digests.get(CertificateID.HASH_SHA1),
                new JcaX509CertificateHolder(ca.intermediate()), serial);
        return new OCSPReqBuilder().addRequest(id).build().getEncoded();
    }

    /** Décode une réponse OCSP en texte lisible (pour l'interface). */
    public String describeOcspResponse(byte[] der) throws Exception {
        OCSPResp resp = new OCSPResp(der);
        if (resp.getStatus() != OCSPResp.SUCCESSFUL) {
            return "Réponse OCSP en erreur (code " + resp.getStatus() + ")";
        }
        BasicOCSPResp basic = (BasicOCSPResp) resp.getResponseObject();
        List<String> lines = new ArrayList<>();
        for (SingleResp r : basic.getResponses()) {
            Object s = r.getCertStatus();
            String status = s == null ? "GOOD" : s instanceof RevokedStatus rs
                    ? "REVOKED depuis " + rs.getRevocationTime().toInstant() : "UNKNOWN";
            lines.add("serial " + r.getCertID().getSerialNumber().toString(16) + " → " + status);
        }
        lines.add("Signée avec " + basic.getSignatureAlgOID() + " (" + basic.getSignature().length + " octets)");
        return String.join("\n", lines);
    }

}
