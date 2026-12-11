package fr.portfolio.qpki.web;

import fr.portfolio.qpki.ca.CertificateProfile;
import fr.portfolio.qpki.cert.*;
import fr.portfolio.qpki.crypto.KeyAlgorithm;
import fr.portfolio.qpki.security.CurrentUser;
import jakarta.validation.Valid;
import java.math.BigInteger;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api")
public class CertificateController {

    private final CertificateService service;
    private final RevocationService revocation;

    public CertificateController(CertificateService service, RevocationService revocation) {
        this.service = service;
        this.revocation = revocation;
    }

    /** Catalogue : algorithmes, profils, motifs de révocation (pour les formulaires). */
    @GetMapping("/public/catalog")
    public Map<String, Object> catalog() {
        return Map.of(
                "algorithms", Arrays.stream(KeyAlgorithm.values())
                        .map(a -> Map.of("code", a.name(), "label", a.getLabel(), "family", a.getFamily())).toList(),
                "profiles", Arrays.stream(CertificateProfile.values())
                        .map(p -> Map.of("code", p.name(), "label", p.getLabel())).toList(),
                "revocationReasons", Arrays.stream(RevocationReason.values()).map(Enum::name).toList());
    }

    @GetMapping("/stats")
    public PkiStats stats() {
        return service.stats();
    }

    @GetMapping("/certificates")
    public List<IssuedCertificate> list() {
        return service.list();
    }

    @GetMapping("/certificates/{id}")
    public IssuedCertificate get(@PathVariable Long id) {
        return service.get(id);
    }

    @GetMapping(value = "/certificates/{id}/pem", produces = MediaType.TEXT_PLAIN_VALUE)
    public String pem(@PathVariable Long id) {
        return service.get(id).getPem();
    }

    @PostMapping("/certificates")
    @ResponseStatus(HttpStatus.CREATED)
    public IssueResponse issue(@Valid @RequestBody IssueRequest request, Authentication auth) {
        return service.issue(request, CurrentUser.name(auth));
    }

    public record RevokeRequest(RevocationReason reason) { }

    @PostMapping("/certificates/{id}/revoke")
    public IssuedCertificate revoke(@PathVariable Long id, @RequestBody(required = false) RevokeRequest body) {
        return service.revoke(id, body == null ? null : body.reason());
    }

    /** Démo : interroge le répondeur OCSP de la PKI pour ce certificat et décode la réponse. */
    @GetMapping("/certificates/{id}/ocsp")
    public Map<String, String> ocspCheck(@PathVariable Long id) throws Exception {
        IssuedCertificate c = service.get(id);
        byte[] req = revocation.buildOcspRequest(c.getCaId(), new BigInteger(c.getSerialNumber(), 16));
        byte[] resp = revocation.ocsp(c.getCaId(), req);
        return Map.of("result", revocation.describeOcspResponse(resp),
                "command", "openssl ocsp -issuer ca.crt -cert cert.pem -url <URL>/pki/" + c.getCaId() + "/ocsp -text");
    }
}
