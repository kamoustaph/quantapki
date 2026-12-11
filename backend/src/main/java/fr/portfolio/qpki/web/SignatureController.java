package fr.portfolio.qpki.web;

import fr.portfolio.qpki.sign.SignResult;
import fr.portfolio.qpki.sign.SigningService;
import fr.portfolio.qpki.sign.VerifyResult;
import java.util.Base64;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.multipart.MultipartFile;

@RestController
@RequestMapping("/api")
public class SignatureController {

    private final SigningService signing;

    public SignatureController(SigningService signing) {
        this.signing = signing;
    }

    /** Signe un fichier (CMS détaché) avec l'AC "classic" (ECDSA) ou "pqc" (ML-DSA). */
    @PostMapping("/sign")
    public SignResult sign(@RequestParam("file") MultipartFile file,
                           @RequestParam(defaultValue = "pqc") String caId) throws Exception {
        return signing.sign(file.getBytes(), caId);
    }

    /** Vérification publique : n'importe qui peut vérifier une signature. */
    @PostMapping("/public/verify")
    public VerifyResult verify(@RequestParam("file") MultipartFile file,
                               @RequestParam(value = "signature", required = false) MultipartFile signature,
                               @RequestParam(value = "signatureBase64", required = false) String signatureBase64)
            throws Exception {
        byte[] p7s = signature != null ? signature.getBytes()
                : Base64.getDecoder().decode(signatureBase64 == null ? "" : signatureBase64.trim());
        return signing.verify(file.getBytes(), p7s);
    }
}
