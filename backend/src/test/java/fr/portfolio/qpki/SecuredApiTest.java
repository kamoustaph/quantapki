package fr.portfolio.qpki;

import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.jwt;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;

/** Sécurité activée : JWT Entra ID obligatoire, rôle PKI.Admin pour émettre / révoquer / signer. */
@SpringBootTest(properties = "app.security.enabled=true")
@AutoConfigureMockMvc
@ActiveProfiles("test")
class SecuredApiTest {

    private static final String ISSUE = """
            {"commonName":"secure.example.test","profile":"TLS_SERVER","keyAlgorithm":"ML_DSA_65","validityDays":30}""";

    @Autowired
    MockMvc mvc;

    @MockitoBean
    JwtDecoder jwtDecoder; // aucun appel réseau à Entra ID pendant les tests

    @Test
    void anonymousIsRejected() throws Exception {
        mvc.perform(get("/api/certificates")).andExpect(status().isUnauthorized());
    }

    @Test
    void publicationAndVerificationStayPublic() throws Exception {
        mvc.perform(get("/pki/pqc/crl")).andExpect(status().isOk());
        mvc.perform(get("/api/public/cas")).andExpect(status().isOk());
        mvc.perform(get("/actuator/health")).andExpect(status().isOk());
    }

    @Test
    void readerCanListButNotIssue() throws Exception {
        mvc.perform(get("/api/certificates").with(jwt())).andExpect(status().isOk());
        mvc.perform(post("/api/certificates").with(jwt()).contentType(MediaType.APPLICATION_JSON).content(ISSUE))
           .andExpect(status().isForbidden());
    }

    @Test
    void adminCanIssueAndIsTraced() throws Exception {
        mvc.perform(post("/api/certificates")
                .with(jwt().jwt(j -> j.claim("preferred_username", "admin@contoso.com"))
                        .authorities(new SimpleGrantedAuthority("ROLE_PKI.Admin")))
                .contentType(MediaType.APPLICATION_JSON).content(ISSUE))
           .andExpect(status().isCreated())
           .andExpect(jsonPath("$.certificate.requestedBy").value("admin@contoso.com"));
    }
}
