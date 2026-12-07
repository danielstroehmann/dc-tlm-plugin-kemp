# NFR: Security & Secrets

> Binding rules. A deviation requires an explicit, reasoned proposal and the
> author's consent — never silently. Security is never traded away for speed or
> economy: the time for doing it right is always available.

## Core posture

- **All security implementations are based strictly on established best
  practices. NEVER hand-roll security** (auth, crypto, session handling, token
  signing, hashing, access control). Use vetted, standard libraries — see the
  "no NIH" rule in [code-style.md](code-style.md).
- **OWASP is always in scope**: consider the OWASP Top 10 (injection, broken
  auth, XSS, access-control, misconfiguration, vulnerable dependencies, …) for
  every feature, and **test against it**, not just reason about it (see
  [testing.md](testing.md)).

## Secrets

- **NEVER** commit secrets, keys, or credentials to git — not even throwaway or
  test keys. If a key is needed for testing, the author provides it temporarily
  in chat; it does not enter the repo.
- On the target system, secrets MAY live in `.env`, but **prefer placing them in
  the deployed, host-side `docker-compose.yml`**. The two files sit next to each
  other, so splitting them adds little real security and costs clarity.
- Deployment scripts generate/populate the `.env`. **On deploy, NEVER overwrite
  existing values**: read the values already present, carry them forward, and
  only prompt for keys that are new or missing. (See [deployment.md](deployment.md).)
- If a secret would ever appear in a diff, stop and warn before proceeding.
- **The committed `docker-compose.yml` holds only `${VAR}` references**, never
  values; the deploy script writes the values into the host-side copy on `m3`
  (mode `600`, see [deployment.md](deployment.md)). `.env`, `./data` and any
  host-side override file are in `.gitignore`.
- **A gitleaks pre-commit and pre-push hook** enforces "no secrets in git"
  mechanically in every project (NIST SSDF PS.1, OWASP Secrets Management Cheat
  Sheet). A hit blocks the commit or push; false positives go into
  `.gitleaks.toml` with a reason.
- **Semgrep runs in the same pre-commit hook** on the staged files (SAST, a few
  seconds). A blocking finding is fixed before the commit; a suppression carries
  `false positive: <reason>`.

## Dependencies & supply chain

- Prefer established, highly-rated standard packages over custom implementations,
  for security and maintainability. Vet a new dependency's reputation before
  adding it. (Rationale and the broader "no NIH" rule live in
  [code-style.md](code-style.md).)
- **The lockfile is always committed**; builds install from it (`npm ci`,
  `pip install --require-hashes`, …), never with floating versions.
- **Base images are pinned** to an exact version tag (better: digest), not
  `latest`.
- **Every deploy is followed by a vulnerability scan** of dependencies and the
  image (Trivy, or the ecosystem's audit tool), in the background — in every
  project, not only those with a security concept (OWASP Top 10 A06, NIST SSDF
  PW.4). Critical and high findings with a fix available are fixed next (see the
  fast path in [testing.md](testing.md)).

## Input handling & validation

- **Validate everything at trust boundaries** — user input, uploads, responses
  from external APIs. There is no economic exception to this.
- Cover the relevant OWASP injection/XSS classes for the inputs in play.

## Authentication & authorization

- Apps are scoped to **one or two users**. The standard login is a single
  **complex password, no username**.
- **Most apps are LAN-only and sit behind Authentik** on the `shared-net`
  Docker network via the reverse proxy — that is the default; the app itself
  then needs no auth. Public exposure only on the author's request (see
  [deployment.md](deployment.md)).
- **Authentik must not be bypassable** (ASVS V8, OWASP Top 10 A01). An app
  behind Authentik publishes **no host port** — it is reachable only via
  `shared-net` through the proxy; if a host port is unavoidable, it binds to
  `127.0.0.1`. Identity and forwarding headers (`X-authentik-*`,
  `X-Forwarded-*`) are trusted only from the proxy (trusted-proxy setting),
  never from arbitrary clients. The real client IP comes from the proxy
  (PROXY protocol at the edge), so rate limits key on it, not on the proxy's
  address.
- Only when Authentik is **not** placed in front, and only on request, add
  per-app auth using standards (**JWT**) — a **lightweight** implementation, not
  a heavyweight framework, and never a self-built scheme.
- **The single-password login is hardened** (ASVS V6/V7, OWASP Top 10 A07), all
  via standard libraries/middleware:
  - brute-force protection: rate limit with growing delay per client;
  - the password is generated or at least 16 characters, stored only as an
    **Argon2id** (or bcrypt) hash, compared in constant time;
  - JWT: algorithm fixed server-side (never `none`, never taken from the
    token), short lifetime, strong secret from the host config;
  - the token lives in a cookie with `HttpOnly`, `Secure`, `SameSite=Lax` or
    `Strict`; state-changing requests are CSRF-protected.

## Web hardening

- **Security headers** on every web UI, set centrally (proxy or middleware):
  `Content-Security-Policy` (no `unsafe-inline` scripts), `X-Content-Type-Options:
  nosniff`, `frame-ancestors 'none'` (or the needed origin), `Referrer-Policy:
  strict-origin-when-cross-origin`, HSTS at the TLS edge (ASVS V3).
- **Release builds contain no debug surface** (OWASP Top 10 A05): no stack
  traces or internal details in responses (generic error to the client, details
  only in the log), no debug endpoints, debug/dev mode off. Dev-only features
  (feedback overlay, seeding) are excluded at build time (see
  [dev-loop.md](dev-loop.md)).

## Data & logging

- Verbose logging to the Docker container logs is the standard debugging
  mechanism and is expected by default (see [deployment.md](deployment.md)).
- **Logs never contain secrets** (ASVS V16, OWASP Logging Cheat Sheet): no
  passwords, tokens, cookies, session IDs, API keys, or full request bodies or
  headers that may carry them. Mask such fields at the logger, not at each call.
- **All log output is in English** (UI texts are German — see
  [code-style.md](code-style.md)).

## Security review: only on request or for a MAJOR release (author, 2026-12-07)

- `/security-review` with OWASP Top 10 coverage runs **only at the review gate**:
  when the author asks for it, or for a MAJOR release (see
  [testing.md](testing.md)). No push, deploy or tag waits for it otherwise.
- **All other rules in this file apply to every change, always.** Security comes
  from these technical rules and the deterministic checks (hooks, post-deploy
  scans, smoke tests), not from the review step.
- When the project has a security concept, a MAJOR release runs the
  concept-based review with residual risk register defined in
  [security-governance.md](security-governance.md).
