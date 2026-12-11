package fr.portfolio.qpki.cert;

/** Le certificat émis, et la clé privée uniquement si elle a été générée par le serveur. */
public record IssueResponse(IssuedCertificate certificate, String certificatePem, String chainPem,
                            String privateKeyPem) { }
