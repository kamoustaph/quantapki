package fr.portfolio.qpki.security;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpMethod;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationConverter;
import org.springframework.security.oauth2.server.resource.authentication.JwtGrantedAuthoritiesConverter;
import org.springframework.security.web.SecurityFilterChain;

/**
 * Sécurité de l'API.
 * <ul>
 *   <li>APP_SECURITY_ENABLED=false (défaut) : tout est ouvert, pour démarrer simplement.</li>
 *   <li>APP_SECURITY_ENABLED=true : "resource server" OAuth2. Un access token Entra ID est exigé
 *       (signature, émetteur et audience vérifiés). Les <b>app roles</b> Entra ID (claim "roles")
 *       deviennent des rôles Spring : seuls les "PKI.Admin" peuvent émettre, révoquer et signer.</li>
 * </ul>
 * Les points de publication PKI (/pki/** : CRL, OCSP, certificats d'AC) restent publics, comme dans
 * toute PKI : n'importe quel client doit pouvoir vérifier un certificat.
 */
@Configuration
public class SecurityConfig {

    public static final String ADMIN_ROLE = "PKI.Admin";

    @Value("${app.security.enabled:false}")
    private boolean securityEnabled;

    @Bean
    SecurityFilterChain securityFilterChain(HttpSecurity http) throws Exception {
        http.csrf(csrf -> csrf.disable()) // API stateless : jeton dans l'en-tête Authorization
            .sessionManagement(s -> s.sessionCreationPolicy(SessionCreationPolicy.STATELESS));

        if (!securityEnabled) {
            http.authorizeHttpRequests(auth -> auth.anyRequest().permitAll());
            return http.build();
        }

        http.authorizeHttpRequests(auth -> auth
                .requestMatchers("/actuator/health/**", "/api/public/**", "/pki/**").permitAll()
                .requestMatchers(HttpMethod.POST, "/api/certificates/**", "/api/sign").hasRole(ADMIN_ROLE)
                .requestMatchers("/api/**").authenticated()
                .anyRequest().denyAll())
            .oauth2ResourceServer(oauth2 -> oauth2.jwt(jwt -> jwt.jwtAuthenticationConverter(rolesConverter())));
        return http.build();
    }

    /** Claim "roles" d'Entra ID → autorités "ROLE_PKI.Admin", etc. */
    private JwtAuthenticationConverter rolesConverter() {
        JwtGrantedAuthoritiesConverter roles = new JwtGrantedAuthoritiesConverter();
        roles.setAuthoritiesClaimName("roles");
        roles.setAuthorityPrefix("ROLE_");
        JwtAuthenticationConverter converter = new JwtAuthenticationConverter();
        converter.setJwtGrantedAuthoritiesConverter(roles);
        return converter;
    }
}
