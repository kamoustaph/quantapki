package fr.portfolio.qpki.web;

import fr.portfolio.qpki.ca.CaService;
import fr.portfolio.qpki.ca.CertificateAuthority;
import fr.portfolio.qpki.cert.CertificateService;
import fr.portfolio.qpki.cert.RevocationService;
import fr.portfolio.qpki.crypto.Pem;
import java.util.List;
import java.util.Map;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

/**
 * Points de publication standard d'une PKI (publics). Ces URL sont écrites dans chaque
 * certificat émis (extensions CRL Distribution Points et Authority Information Access) :
 * openssl, un navigateur ou un serveur peuvent les interroger directement.
 */
@RestController
public class PkiPublicationController {

    private final CaService caService;
    private final CertificateService certificates;
    private final RevocationService revocation;

    public PkiPublicationController(CaService caService, CertificateService certificates,
                                    RevocationService revocation) {
        this.caService = caService;
        this.certificates = certificates;
        this.revocation = revocation;
    }

    @GetMapping(value = "/pki/{caId}/crl", produces = "application/pkix-crl")
    public byte[] crl(@PathVariable String caId) {
        return revocation.crl(caId);
    }

    @PostMapping(value = "/pki/{caId}/ocsp", consumes = "application/ocsp-request",
            produces = "application/ocsp-response")
    public byte[] ocsp(@PathVariable String caId, @RequestBody byte[] request) {
        return revocation.ocsp(caId, request);
    }

    @GetMapping(value = "/pki/{caId}/ca.crt", produces = "application/pkix-cert")
    public byte[] caCert(@PathVariable String caId) throws Exception {
        return caService.get(caId).intermediate().getEncoded();
    }

    @GetMapping(value = "/pki/{caId}/chain.pem", produces = MediaType.TEXT_PLAIN_VALUE)
    public String chain(@PathVariable String caId) {
        return certificates.chainPem(caService.get(caId));
    }

    /** Les AC, pour le tableau de bord. */
    @GetMapping("/api/public/cas")
    public List<Map<String, Object>> cas() {
        return caService.all().stream().map(this::describe).toList();
    }

    private Map<String, Object> describe(CertificateAuthority ca) {
        return Map.of(
                "id", ca.id(),
                "name", ca.name(),
                "family", ca.family(),
                "algorithm", ca.algorithm().getLabel(),
                "rootAlgorithm", ca.root().getSigAlgName(),
                "rootSubject", ca.root().getSubjectX500Principal().getName(),
                "issuingSubject", ca.intermediate().getSubjectX500Principal().getName(),
                "notAfter", ca.intermediate().getNotAfter().toInstant(),
                "publicKeyBytes", ca.intermediate().getPublicKey().getEncoded().length,
                "chainPem", Pem.write(ca.intermediate()) + Pem.write(ca.root()));
    }

    @ExceptionHandler(IllegalArgumentException.class)
    public ResponseEntity<String> notFound(IllegalArgumentException e) {
        return ResponseEntity.notFound().build();
    }
}
