package fr.portfolio.qpki;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

import com.jayway.jsonpath.JsonPath;
import java.util.Base64;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.mock.web.MockMultipartFile;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;

@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
class SignatureAndLabTest {

    @Autowired
    MockMvc mvc;

    @ParameterizedTest
    @ValueSource(strings = {"classic", "pqc"})
    void signThenVerifyThenDetectTampering(String caId) throws Exception {
        MockMultipartFile doc = new MockMultipartFile("file", "contrat.txt", "text/plain", "Contrat v1".getBytes());
        String json = mvc.perform(multipart("/api/sign").file(doc).param("caId", caId))
                .andExpect(status().isOk()).andReturn().getResponse().getContentAsString();
        String p7s = JsonPath.read(json, "$.p7sBase64");
        MockMultipartFile sig = new MockMultipartFile("signature", "contrat.p7s", "application/pkcs7-signature",
                Base64.getDecoder().decode(p7s));

        mvc.perform(multipart("/api/public/verify").file(doc).file(sig))
           .andExpect(jsonPath("$.valid").value(true))
           .andExpect(jsonPath("$.caId").value(caId));

        MockMultipartFile tampered = new MockMultipartFile("file", "contrat.txt", "text/plain", "Contrat v2".getBytes());
        mvc.perform(multipart("/api/public/verify").file(tampered).file(sig))
           .andExpect(jsonPath("$.valid").value(false))
           .andExpect(jsonPath("$.signatureValid").value(false));
    }

    @Test
    void hybridKemRoundTrip() throws Exception {
        mvc.perform(post("/api/lab/hybrid").contentType(MediaType.APPLICATION_JSON)
                .content("{\"message\":\"Bonjour post-quantique\"}"))
           .andExpect(status().isOk())
           .andExpect(jsonPath("$.success").value(true))
           .andExpect(jsonPath("$.recovered").value("Bonjour post-quantique"))
           .andExpect(jsonPath("$.mlKemCiphertextBytes").value(1088));
    }

    @Test
    void benchmarkComparesClassicAndPqc() throws Exception {
        mvc.perform(get("/api/lab/benchmark").param("iterations", "2"))
           .andExpect(status().isOk())
           .andExpect(jsonPath("$.signatures.length()").value(8))
           .andExpect(jsonPath("$.kems.length()").value(4));
    }
}
