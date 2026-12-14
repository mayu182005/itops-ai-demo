package dev.itops.demo.identity;

import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpStatus;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.security.crypto.factory.PasswordEncoderFactories;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.HttpStatusEntryPoint;

/**
 * HTTP authentication. Uses stateless Basic authentication with in-memory users, which is enough
 * for a local demo. A production deployment would use OIDC or JWT and keep {@link Caller} unchanged.
 */
@Configuration
@EnableMethodSecurity
public class SecurityConfig {

    private static final List<Caller> USERS = List.of(
            new Caller("vera", "acme", Set.of(Role.VIEWER)),
            new Caller("oscar", "acme", Set.of(Role.VIEWER, Role.OPERATOR)),
            new Caller("anna", "acme", Set.of(Role.VIEWER, Role.OPERATOR, Role.APPROVER)),
            new Caller("gina", "globex", Set.of(Role.VIEWER, Role.OPERATOR, Role.APPROVER)));

    /**
     * Password hashing.
     *
     * @return delegating encoder (bcrypt by default)
     */
    @Bean
    PasswordEncoder passwordEncoder() {
        return PasswordEncoderFactories.createDelegatingPasswordEncoder();
    }

    /**
     * Demo users. A fresh principal is built per lookup because Spring erases its credentials.
     *
     * @param encoder  password encoder
     * @param password shared demo password
     * @return user lookup
     */
    @Bean
    UserDetailsService users(PasswordEncoder encoder, @Value("${showcase.demo-password}") String password) {
        String hash = encoder.encode(password);
        Map<String, Caller> byName = USERS.stream().collect(Collectors.toMap(Caller::userId, c -> c));
        return name -> {
            Caller caller = byName.get(name);
            if (caller == null) {
                throw new UsernameNotFoundException(name);
            }
            return new DemoUser(caller, hash, caller.roles().stream()
                    .map(r -> new SimpleGrantedAuthority("ROLE_" + r)).toList());
        };
    }

    /**
     * URL rules. CSRF protection is off because there is no cookie or session to ride on.
     *
     * @param http builder
     * @return filter chain
     * @throws Exception on misconfiguration
     */
    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
        return http
                .csrf(c -> c.disable())
                .sessionManagement(s -> s.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .authorizeHttpRequests(a -> a
                        .requestMatchers("/", "/index.html", "/actuator/health", "/v3/api-docs/**",
                                "/swagger-ui/**", "/swagger-ui.html").permitAll()
                        .anyRequest().authenticated())
                .httpBasic(Customizer.withDefaults())
                .exceptionHandling(e -> e.authenticationEntryPoint(new HttpStatusEntryPoint(HttpStatus.UNAUTHORIZED)))
                .build();
    }
}
