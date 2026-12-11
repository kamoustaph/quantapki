package fr.portfolio.qpki.sign;

public record SignResult(String caId, String algorithm, String signer, String documentSha256,
                         int signatureBytes, int p7sBytes, double durationMs, String p7sBase64) { }
