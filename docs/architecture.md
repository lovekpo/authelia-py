# Architecture

## 1. Layers

```mermaid
flowchart LR
  subgraph entrypoints
    API["api/v1 (JSON)"]
    OIDC["api/oidc (OAuth2/OIDC)"]
    WEB["web (Jinja2 portal)"]
    CLI["cli (typer)"]
  end
  subgraph domain
    AUTHN[authentication]
    AUTHZ[authorization]
    SESS[session]
    USER[user]
    REG[regulation]
    ID[identity]
    NOTIF[notification]
    PREF[preference]
    TOTP[totp]
    WA[webauthn]
    DUO[duo]
    OP[oidc]
    RL[ratelimit]
    ENC[encryption]
  end
  subgraph infrastructure
    CFG[config]
    DB[(MySQL / SQLite)]
    R[(Redis)]
    TPL[Jinja2 templates]
  end
  API --> AUTHN & AUTHZ & SESS & ID & TOTP & WA & DUO & PREF & RL
  API -->|Bearer| OP
  WEB --> AUTHN & SESS & ID
  OIDC --> OP & SESS & USER
  CLI --> REG & ID & OP & TOTP & ENC
  AUTHN --> USER & REG & SESS
  ID --> NOTIF & USER & SESS
  USER -->|file / LDAP| CFG
  REG & ID & PREF & TOTP & WA & DUO & OP --> DB
  RL --> R
  SESS --> R
  NOTIF --> TPL
```

## 2. Forward-auth decision

```mermaid
sequenceDiagram
  participant B as Browser
  participant P as Reverse proxy
  participant A as authelia-py
  participant U as Upstream app
  B->>P: GET https://secure.example.com/x
  P->>A: GET /api/v1/authz/forward-auth (X-Forwarded-Host/Uri/Proto/Method, Cookie)
  A->>A: authn strategies in order: Authorization (Basic / Bearer) → session cookie (Redis)
  A->>A: Authorizer.policy_for(target, subject) × session level
  alt allowed
    A-->>P: 200 + Remote-User/Groups/Name/Email
    P->>U: request + Remote-* headers
  else not authenticated enough
    A-->>P: 302 Location: https://auth.example.com/?rd=...&rm=GET
    P-->>B: 302 → portal (login, 2FA) → back to rd
  else header credentials valid but not enough
    A-->>P: 401 WWW-Authenticate (407 for Proxy-Authorization)
  else denied
    A-->>P: 403
  end
```

Rate limiting runs before routing (`entrypoints/api/rate_limit.py`, pure ASGI): sensitive
endpoints are mapped to `server.endpoints.rate_limits.<name>`, counted per client IP in
Redis fixed windows (`{prefix}:ratelimit:…`), and answered with 429 + `Retry-After`.
Refused requests and exempt responses (e.g. a successful OIDC token request) give their
quota back. An unreachable Redis fails open — regulation still guards logins.

## 3. Data model

| Table | Feature | Purpose |
|---|---|---|
| `authentication_logs` | regulation | every 1FA/2FA attempt (ban decisions per user / IP, audit) |
| `user_preferences` | preference | preferred 2FA method |
| `identity_verifications` | identity | password-reset links (token digest only) |
| `one_time_codes` | identity | elevation codes (HMAC digest keyed from `STORAGE_ENCRYPTION_KEY`, attempt counter) |
| `totp_configurations`, `totp_history` | totp | encrypted secrets, used time-steps (replay guard) |
| `webauthn_credentials`, `webauthn_users` | webauthn | credentials, per-user opaque handle |
| `duo_devices` | duo | selected Duo device/method |
| `oauth2_*`, `user_opaque_identifiers` | oidc | consent, preconfigured consent, tokens (HMAC digests; kinds include `par` pushed requests and `assertion` used client-assertion jtis), subject ids |
| `regulation_bans` | regulation | manual bans by an administrator (user / IP, expiry, revocation) |
| `regulation_resets` | regulation | per user / IP: failures up to this time no longer count (ban revoked) |
| `encryption_checks` | encryption | known value encrypted with `STORAGE_ENCRYPTION_KEY` (startup key check) |

Sessions are not in the database: Redis key `authelia:session:<sha256(id)>` (JSON, TTL).
