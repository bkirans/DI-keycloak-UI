package com.example.login;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpSession;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.core.ParameterizedTypeReference;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.http.client.SimpleClientHttpRequestFactory;
import org.springframework.util.LinkedMultiValueMap;
import org.springframework.util.MultiValueMap;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.client.HttpClientErrorException;
import org.springframework.web.client.RestClient;
import org.springframework.web.client.RestClientException;

import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;

@RestController
@RequestMapping("/api")
public class AuthController {

    record LoginRequest(String username, String password) {}

    private static final Logger log = LoggerFactory.getLogger(AuthController.class);
    private static final ObjectMapper JSON = new ObjectMapper();

    private final RestClient rest;
    private final String oidc, clientId, clientSecret, requiredRole, appOrigin;

    // Simple in-memory limiter: 10 login attempts / 15 min / IP. Use Bucket4j + Redis if you run >1 instance.
    private final Map<String, Deque<Long>> attempts = new ConcurrentHashMap<>();

    public AuthController(@Value("${keycloak.url}") String url,
                          @Value("${keycloak.realm}") String realm,
                          @Value("${keycloak.client-id}") String clientId,
                          @Value("${keycloak.client-secret:}") String clientSecret,
                          @Value("${keycloak.required-role:}") String requiredRole,
                          @Value("${app.origin}") String appOrigin) {
        this.oidc = url.replaceAll("/$", "") + "/realms/" + realm + "/protocol/openid-connect";
        this.clientId = clientId;
        this.clientSecret = clientSecret;
        this.requiredRole = requiredRole;
        this.appOrigin = appOrigin;
        var f = new SimpleClientHttpRequestFactory();
        f.setConnectTimeout(Duration.ofSeconds(5));
        f.setReadTimeout(Duration.ofSeconds(8));
        this.rest = RestClient.builder().requestFactory(f).build();
    }

    @PostMapping("/login")
    public ResponseEntity<Map<String, Object>> login(@RequestBody(required = false) LoginRequest body,
                                                     HttpServletRequest req) {
        String origin = req.getHeader("Origin");
        if (origin != null && !origin.equals(appOrigin)) return fail(HttpStatus.FORBIDDEN, "Forbidden.");
        if (tooManyAttempts(req.getRemoteAddr()))
            return fail(HttpStatus.TOO_MANY_REQUESTS, "Too many attempts. Try again in a few minutes.");

        if (body == null || body.username() == null || body.password() == null
                || body.username().isBlank() || body.password().isEmpty()
                || body.username().length() > 255 || body.password().length() > 1024)
            return fail(HttpStatus.BAD_REQUEST, "Enter your username and password.");

        MultiValueMap<String, String> form = new LinkedMultiValueMap<>();
        form.add("grant_type", "password");
        form.add("client_id", clientId);
        form.add("scope", "openid profile email");
        form.add("username", body.username().trim());
        form.add("password", body.password());
        if (!clientSecret.isBlank()) form.add("client_secret", clientSecret);

        Map<String, Object> tokens;
        try {
            tokens = rest.post().uri(oidc + "/token")
                    .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                    .body(form)
                    .retrieve()
                    .body(new ParameterizedTypeReference<Map<String, Object>>() {});
        } catch (HttpClientErrorException e) {
            if (e.getStatusCode().value() == 401 || e.getResponseBodyAsString().contains("invalid_grant")) {
                // Same message for unknown user / wrong password / disabled account (no user enumeration)
                return fail(HttpStatus.UNAUTHORIZED, "Invalid username or password.");
            }
            log.error("Keycloak client error {}: {}", e.getStatusCode(), e.getResponseBodyAsString());
            return fail(HttpStatus.BAD_GATEWAY, "Sign-in is not configured correctly.");
        } catch (RestClientException e) {
            log.error("Keycloak unreachable: {}", e.getMessage());
            return fail(HttpStatus.BAD_GATEWAY, "Sign-in service is unavailable. Try again shortly.");
        }

        String accessToken = (String) tokens.get("access_token");
        String refreshToken = (String) tokens.get("refresh_token");
        Map<String, Object> claims = decodeJwt(accessToken); // received directly from Keycloak over TLS
        List<String> roles = realmRoles(claims);

        // Authorisation: valid Keycloak user, but must also hold the required role
        if (!requiredRole.isBlank() && !roles.contains(requiredRole)) {
            revoke(refreshToken);
            return fail(HttpStatus.FORBIDDEN, "Your account is not authorised to use this application.");
        }

        String username = (String) claims.get("preferred_username");
        Map<String, Object> user = new LinkedHashMap<>();
        user.put("username", username);
        user.put("name", claims.getOrDefault("name", username));
        user.put("email", claims.get("email"));
        user.put("roles", roles);

        // New session ID on login prevents session fixation. Tokens stay on the server only.
        HttpSession old = req.getSession(false);
        if (old != null) old.invalidate();
        HttpSession session = req.getSession(true);
        session.setAttribute("user", user);
        session.setAttribute("refreshToken", refreshToken);

        return ResponseEntity.ok(Map.of("authenticated", true, "user", user));
    }

    @GetMapping("/me")
    public ResponseEntity<Map<String, Object>> me(HttpServletRequest req) {
        HttpSession s = req.getSession(false);
        if (s == null || s.getAttribute("user") == null)
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body(Map.of("authenticated", false));
        return ResponseEntity.ok(Map.of("authenticated", true, "user", s.getAttribute("user")));
    }

    @PostMapping("/logout")
    public Map<String, Object> logout(HttpServletRequest req) {
        HttpSession s = req.getSession(false);
        if (s != null) {
            revoke((String) s.getAttribute("refreshToken"));
            s.invalidate();
        }
        return Map.of("authenticated", false);
    }

    // ---- helpers ----

    private void revoke(String refreshToken) {
        if (refreshToken == null) return;
        MultiValueMap<String, String> f = new LinkedMultiValueMap<>();
        f.add("client_id", clientId);
        f.add("refresh_token", refreshToken);
        if (!clientSecret.isBlank()) f.add("client_secret", clientSecret);
        try {
            rest.post().uri(oidc + "/logout").contentType(MediaType.APPLICATION_FORM_URLENCODED)
                .body(f).retrieve().toBodilessEntity();
        } catch (RestClientException e) {
            log.warn("Keycloak logout failed: {}", e.getMessage());
        }
    }

    private boolean tooManyAttempts(String ip) {
        long now = System.currentTimeMillis(), window = Duration.ofMinutes(15).toMillis();
        Deque<Long> q = attempts.computeIfAbsent(ip, k -> new ArrayDeque<>());
        synchronized (q) {
            while (!q.isEmpty() && now - q.peekFirst() > window) q.pollFirst();
            if (q.size() >= 10) return true;
            q.addLast(now);
            return false;
        }
    }

    private static Map<String, Object> decodeJwt(String jwt) {
        try {
            byte[] payload = Base64.getUrlDecoder().decode(jwt.split("\\.")[1]);
            return JSON.readValue(new String(payload, StandardCharsets.UTF_8), new TypeReference<>() {});
        } catch (Exception e) {
            throw new IllegalStateException("Unreadable token from Keycloak", e);
        }
    }

    @SuppressWarnings("unchecked")
    private static List<String> realmRoles(Map<String, Object> claims) {
        Object ra = claims.get("realm_access");
        if (ra instanceof Map<?, ?> m && m.get("roles") instanceof List<?> l) return (List<String>) l;
        return List.of();
    }

    private static ResponseEntity<Map<String, Object>> fail(HttpStatus status, String message) {
        return ResponseEntity.status(status).body(Map.of("authenticated", false, "message", message));
    }
}
