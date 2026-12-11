package fr.portfolio.qpki.sign;

import java.util.List;

public record VerifyResult(boolean valid, boolean signatureValid, boolean trustedChain, boolean revoked,
                           boolean expired, String signer, String algorithm, String caId,
                           List<String> details) { }
