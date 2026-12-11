package fr.portfolio.qpki.security;

import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.jwt.Jwt;

/** Nom lisible de l'utilisateur, tiré du jeton Entra ID (pour la traçabilité des émissions). */
public final class CurrentUser {

    private CurrentUser() { }

    public static String name(Authentication auth) {
        if (auth != null && auth.getPrincipal() instanceof Jwt jwt) {
            String name = jwt.getClaimAsString("preferred_username");
            if (name == null) {
                name = jwt.getClaimAsString("name");
            }
            return name != null ? name : jwt.getSubject();
        }
        return "anonyme";
    }
}
