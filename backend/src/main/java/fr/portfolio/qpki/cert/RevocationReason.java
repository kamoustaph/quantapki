package fr.portfolio.qpki.cert;

import org.bouncycastle.asn1.x509.CRLReason;

/** Motifs de révocation (RFC 5280 §5.3.1). */
public enum RevocationReason {
    UNSPECIFIED(CRLReason.unspecified),
    KEY_COMPROMISE(CRLReason.keyCompromise),
    AFFILIATION_CHANGED(CRLReason.affiliationChanged),
    SUPERSEDED(CRLReason.superseded),
    CESSATION_OF_OPERATION(CRLReason.cessationOfOperation);

    private final int code;

    RevocationReason(int code) { this.code = code; }

    public int code() { return code; }
}
