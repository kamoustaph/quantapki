package fr.portfolio.qpki.web;

import java.net.InetAddress;
import java.util.LinkedHashMap;
import java.util.Map;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class InfoController {

    @Value("${app.version:dev}")
    private String version;

    @Value("${app.security.enabled:false}")
    private boolean securityEnabled;

    /** Infos publiques : version déployée, conteneur qui répond, sécurité active ou non. */
    @GetMapping("/api/public/info")
    public Map<String, Object> info() throws Exception {
        Map<String, Object> info = new LinkedHashMap<>();
        info.put("application", "QuantaPKI");
        info.put("version", version);
        info.put("hostname", InetAddress.getLocalHost().getHostName());
        info.put("securityEnabled", securityEnabled);
        info.put("javaVersion", System.getProperty("java.version"));
        return info;
    }

    /** Claims du jeton et rôles reçus : très utile pour comprendre OIDC / OAuth2 en démo. */
    @GetMapping("/api/me")
    public Map<String, Object> me(Authentication auth) {
        if (auth != null && auth.getPrincipal() instanceof Jwt jwt) {
            Map<String, Object> result = new LinkedHashMap<>(jwt.getClaims());
            result.put("_springAuthorities", auth.getAuthorities().stream().map(GrantedAuthority::getAuthority).toList());
            return result;
        }
        return Map.of("user", "anonyme", "info", "sécurité désactivée : aucun jeton requis");
    }
}
