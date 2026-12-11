package fr.portfolio.qpki.cert;

import java.util.Map;

public record PkiStats(long total, long valid, long revoked, long expired, long expiringSoon,
                       long postQuantum, Map<String, Long> byAlgorithm, int expiryWarningDays) { }
