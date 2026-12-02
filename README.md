
# Keycloak login screen (Java / Spring Boot)

Browser form -> Spring Boot backend -> Keycloak token endpoint. The browser never talks to Keycloak
and never sees tokens; it only gets an HttpOnly, SameSite=Strict session cookie.

## 1. Keycloak setup
1. Realm -> Clients -> Create client: Client ID `web-login`, OpenID Connect.
2. Turn **Direct access grants** ON. Turn **Client authentication** ON (copy secret from Credentials tab)
   or leave OFF for a public client.
3. Optional: create a realm role (e.g. `app-user`), assign it to allowed users, set `REQUIRED_ROLE=app-user`.
4. Realm settings -> Security defenses -> Brute force detection: ON.

## 2. Run (Java 17+, Maven)
    export KEYCLOAK_URL=https://keycloak.example.com
    export KEYCLOAK_REALM=myrealm
    export KEYCLOAK_CLIENT_ID=web-login
    export KEYCLOAK_CLIENT_SECRET=...        # if confidential
    export REQUIRED_ROLE=app-user            # optional
    mvn spring-boot:run                      # http://localhost:8080

## 3. Production checklist
- HTTPS only (reverse proxy); `COOKIE_SECURE=true`, `APP_ORIGIN=https://your.host`.
- Use Spring Session + Redis instead of in-memory sessions, and a shared rate limiter if running multiple instances.

## Responses
| Case | HTTP |
|---|---|
| Valid user (with required role) | 200 + session cookie |
| Wrong password / unknown / disabled | 401 |
| Valid user without required role | 403 |
| Too many attempts | 429 |
| Keycloak down / misconfigured | 502 |

## Unit Testing is pending
All the unit testing are in prending stage yet to perform 

#This is an example of Key Cloak UI is plain javascript and MW is Spring boot Java 

## Edit by swathi