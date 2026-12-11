package fr.portfolio.qpki;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

import com.jayway.jsonpath.JsonPath;
import fr.portfolio.qpki.cert.RevocationService;
import java.io.ByteArrayInputStream;
import java.math.BigInteger;
import java.security.cert.CertificateFactory;
import java.security.cert.X509CRL;
import java.security.cert.X509Certificate;
import org.bouncycastle.cert.ocsp.BasicOCSPResp;
import org.bouncycastle.cert.ocsp.OCSPResp;
import org.bouncycastle.cert.ocsp.RevokedStatus;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;

/** Parcours complet de la PKI : émission, CRL, OCSP, révocation (sécurité désactivée). */
@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
class PkiApiTest {

    @Autowired
    MockMvc mvc;

    @Autowired
    RevocationService revocation;

    private String issue(String cn, String alg) throws Exception {
        return mvc.perform(post("/api/certificates").contentType(MediaType.APPLICATION_JSON).content("""
                {"commonName":"%s","dnsNames":["%s"],"profile":"TLS_SERVER","keyAlgorithm":"%s","validityDays":90}
                """.formatted(cn, cn, alg)))
            .andExpect(status().isCreated())
            .andReturn().getResponse().getContentAsString();
    }

    private static X509Certificate parse(String pem) throws Exception {
        return (X509Certificate) CertificateFactory.getInstance("X.509", "BC")
                .generateCertificate(new ByteArrayInputStream(pem.getBytes()));
    }

    @Test
    void twoCertificateAuthoritiesClassicAndPostQuantum() throws Exception {
        mvc.perform(get("/api/public/cas"))
           .andExpect(status().isOk())
           .andExpect(jsonPath("$[0].id").value("classic"))
           .andExpect(jsonPath("$[1].id").value("pqc"))
           .andExpect(jsonPath("$[1].family").value("PQC"));
    }

    @Test
    void issuesPostQuantumCertificateChainedToPqcCa() throws Exception {
        String json = issue("api.example.test", "ML_DSA_65");
        assertThat((String) JsonPath.read(json, "$.certificate.caId")).isEqualTo("pqc");
        assertThat((String) JsonPath.read(json, "$.privateKeyPem")).contains("PRIVATE KEY");

        X509Certificate cert = parse(JsonPath.read(json, "$.certificatePem"));
        X509Certificate issuing = parse(JsonPath.read(json, "$.chainPem"));
        assertThat(cert.getSigAlgName()).isEqualToIgnoringCase("ML-DSA-65");
        cert.verify(issuing.getPublicKey(), "BC"); // signé par l'AC intermédiaire ML-DSA
        assertThat(cert.getExtensionValue("1.3.6.1.5.5.7.1.1")).isNotNull(); // AIA (OCSP)
    }

    @Test
    void issuesFromCsrWithoutEverSeeingThePrivateKey() throws Exception {
        java.security.KeyPair kp = fr.portfolio.qpki.crypto.KeyAlgorithm.ML_DSA_44.generateKeyPair();
        var csr = new org.bouncycastle.pkcs.jcajce.JcaPKCS10CertificationRequestBuilder(
                new org.bouncycastle.asn1.x500.X500Name("CN=device-42"), kp.getPublic())
                .build(new org.bouncycastle.operator.jcajce.JcaContentSignerBuilder("ML-DSA-44")
                        .setProvider("BC").build(kp.getPrivate()));
        String csrPem = fr.portfolio.qpki.crypto.Pem.write(csr).replace("\n", "\\n").replace("\r", "");
        String json = mvc.perform(post("/api/certificates").contentType(MediaType.APPLICATION_JSON).content("""
                {"commonName":"device-42","profile":"TLS_CLIENT","validityDays":30,"csrPem":"%s"}"""
                .formatted(csrPem)))
            .andExpect(status().isCreated()).andReturn().getResponse().getContentAsString();
        assertThat((String) JsonPath.read(json, "$.certificate.keyAlgorithm")).isEqualTo("ML_DSA_44");
        assertThat((Object) JsonPath.read(json, "$.privateKeyPem")).isNull();
        assertThat(parse(JsonPath.read(json, "$.certificatePem")).getPublicKey()).isEqualTo(kp.getPublic());
    }

    @Test
    void rejectsGarbageCsr() throws Exception {
        mvc.perform(post("/api/certificates").contentType(MediaType.APPLICATION_JSON).content("""
                {"commonName":"x","profile":"TLS_CLIENT","validityDays":30,"csrPem":"pas une CSR"}"""))
           .andExpect(status().isBadRequest());
    }

    @Test
    void rejectsInvalidRequest() throws Exception {
        mvc.perform(post("/api/certificates").contentType(MediaType.APPLICATION_JSON).content("""
                {"commonName":"","profile":"TLS_SERVER","validityDays":5000}"""))
           .andExpect(status().isBadRequest());
    }

    @Test
    void revocationAppearsInCrlAndOcsp() throws Exception {
        String json = issue("revoke-me.example.test", "ECDSA_P256");
        Integer id = JsonPath.read(json, "$.certificate.id");
        String serial = JsonPath.read(json, "$.certificate.serialNumber");

        mvc.perform(post("/api/certificates/" + id + "/revoke").contentType(MediaType.APPLICATION_JSON)
                .content("{\"reason\":\"KEY_COMPROMISE\"}"))
           .andExpect(status().isOk())
           .andExpect(jsonPath("$.status").value("REVOKED"));

        // CRL signée contenant le numéro de série
        byte[] crlDer = mvc.perform(get("/pki/classic/crl")).andExpect(status().isOk())
                .andReturn().getResponse().getContentAsByteArray();
        X509CRL crl = (X509CRL) CertificateFactory.getInstance("X.509", "BC")
                .generateCRL(new ByteArrayInputStream(crlDer));
        assertThat(crl.getRevokedCertificate(new BigInteger(serial, 16))).isNotNull();

        // Réponse OCSP "révoqué"
        byte[] req = revocation.buildOcspRequest("classic", new BigInteger(serial, 16));
        byte[] respDer = mvc.perform(post("/pki/classic/ocsp").contentType("application/ocsp-request").content(req))
                .andExpect(status().isOk()).andReturn().getResponse().getContentAsByteArray();
        BasicOCSPResp basic = (BasicOCSPResp) new OCSPResp(respDer).getResponseObject();
        assertThat(basic.getResponses()[0].getCertStatus()).isInstanceOf(RevokedStatus.class);

        mvc.perform(post("/api/certificates/" + id + "/revoke")).andExpect(status().isConflict());
    }

    @Test
    void goodCertificateIsGoodInOcspForPqcCa() throws Exception {
        String json = issue("good.example.test", "ML_DSA_44");
        Integer id = JsonPath.read(json, "$.certificate.id");
        mvc.perform(get("/api/certificates/" + id + "/ocsp"))
           .andExpect(status().isOk())
           .andExpect(jsonPath("$.result").value(org.hamcrest.Matchers.containsString("GOOD")));
    }

    @Test
    void statsCountPostQuantumCertificates() throws Exception {
        issue("stats.example.test", "ML_DSA_87");
        mvc.perform(get("/api/stats"))
           .andExpect(status().isOk())
           .andExpect(jsonPath("$.postQuantum").value(org.hamcrest.Matchers.greaterThan(0)));
    }

    @Test
    void publicationEndpointsAndHealth() throws Exception {
        mvc.perform(get("/pki/pqc/ca.crt")).andExpect(status().isOk());
        mvc.perform(get("/pki/pqc/chain.pem")).andExpect(status().isOk());
        mvc.perform(get("/pki/unknown/crl")).andExpect(status().isNotFound());
        mvc.perform(get("/actuator/health")).andExpect(status().isOk());
    }
}
