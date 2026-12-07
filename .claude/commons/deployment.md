# NFR: Deployment & Hosting

> Binding rules. A deviation requires an explicit, reasoned proposal and the
> author's consent. Default is always production-ready; prototypes only on
> explicit request.

## Environment: home-lab host `m3`

- Projects are hosted on **`m3`**: Ubuntu 24.04, **x86_64**, Docker Engine, LAN
  address `192.168.0.30`. **Docker-first** architecture is the default — design
  for containers from the start.
- Each app lives in **`/usr/local/docker/<app>/`** on `m3` (compose file,
  `.env`, `./data`). Deployment copies the app from the local repo via
  rsync/SSH to `root@m3:/usr/local/docker/<app>` and **builds the image on
  `m3`** (native amd64) — no registry. Local builds on the Mac are arm64 and are
  never shipped to `m3`.
- **Images carry the version tag** (`<app>:<VERSION>`, plus `latest`), so a
  rollback is starting the previous tag.
- The agent may inspect `m3` read-only via `ssh root@m3` to check facts before
  asking the author; changes on `m3` only on request.

## Edge: reverse proxy, TLS, exposure

- The single entry point is **`stroehmi-critical-proxy`** (OpenResty with a
  CrowdSec bouncer) — the only container publishing 80/443. TLS terminates there
  with Let's Encrypt certificates for `stroehmi.net` / `stroehmi.de`.
- Each web app gets a vhost **`<name>.stroehmi.net`** in
  `stroehmi-critical/data/nginx/config/nginx.conf`. Split DNS: Pi-hole resolves
  to `m3` in the LAN, public DNS to the WAN address.
- **Default exposure is LAN-only** (`allow 192.168.0.0/24; deny all;`), with
  Authentik (`auth_request` to the outpost) in front where the app has no own
  login.
- **Public (internet) exposure only on the author's explicit request.** A public
  app has CrowdSec in front and either Authentik or the hardened per-app login
  from [security.md](security.md) — never neither. Currently public with their
  own login: `afa`, `fileshare`, `tagebuch`, plus `inbound` (webhook) and
  `auth` (Authentik).
- **The router (FritzBox) forwards only 443 and 2222 (SSH) to `m3`.** Every
  other port on `m3` is LAN-only, whatever `ufw` says (Docker bypasses `ufw`).
- The proxy's `nginx.conf` is a read-only single-file bind mount: an edit on the
  host (which replaces the file) reaches the container only after a container
  restart — test it first in a throwaway container with the same mounts.
- **Security headers:** the proxy sets `X-Content-Type-Options: nosniff`,
  `Referrer-Policy` and HSTS (host only, no `includeSubDomains`) for every vhost
  unless the app sends its own value. **CSP and `frame-ancestors` are set by
  each app** (see [security.md](security.md)) — globally they would break
  embeddings such as Grafana in Home Assistant.

## Fast deploy (author, 2026-12-07)

Part of the fast path in [testing.md](testing.md): a finished feature runs on
`m3` within 1–2 minutes.

- **One command, `scripts/deploy`:** rsync only what changed (`.dockerignore`
  keeps `node_modules`, `.git`, `./data` and the like out), build on `m3` **with
  the layer cache** (the Dockerfile installs dependencies before copying the
  source; never `--no-cache` by default), `docker compose up -d`, wait for the
  `healthcheck`, run the smoke tests. Budget for a code-only change: **≤ 45 s**
  deploy plus **≤ 15 s** smoke tests; state the measured time.
- **Automatic rollback:** before the restart, the running image is kept as
  `<app>:previous`. An unhealthy container or a red smoke test starts
  `previous` again and reports it. **Exception:** if the deploy ran a migration,
  no automatic image rollback (the old version must not run on newer data, see
  "Upgrades" below) — stop and report; the restic snapshot is the way back.
- **After the deploy, in the background, non-blocking:** Trivy image scan,
  Lighthouse (mobile and desktop) and an OWASP ZAP baseline scan from the LAN.
  Result as one line to the author (optionally via MQTT, see below).
- The **upgrade test** (below) runs in the blocking path when the change touches
  persisted state, its format or a migration; otherwise in the background after
  the deploy.

## Data layout

- Persisted / to-be-secured data goes under **`./data`**, organized into
  topic-specific subdirectories. Keep state out of the image.

## Networking

- The web container joins the **`shared-net`** Docker network — this is the
  standard. **Authentik and the reverse proxy live there.**
- The web container publishes **no host port**; it is reached only through the
  proxy on `shared-net` (otherwise LAN restriction and Authentik could be
  bypassed, see [security.md](security.md)). A non-HTTP service that must be
  reachable directly (e.g. MQTT) is the exception and named in the project's
  CLAUDE.md.
- **Databases and internal services stay off `shared-net`**: they sit only on
  the app's own compose network (`internal: true` where no outbound access is
  needed), so another app on `shared-net` cannot reach them.

## Container hardening (CIS Docker Benchmark)

Part of every compose file, not a per-project decision:

- the process runs as a **non-root user** (`USER` in the image);
- `cap_drop: [ALL]` (add back only a named, justified capability);
- `security_opt: [no-new-privileges:true]`;
- `read_only: true` where the app allows it, with writable paths only in
  `./data` volumes or `tmpfs`;
- never `privileged: true`, never mount `/var/run/docker.sock`;
- base image pinned to an exact version (see [security.md](security.md));
- `restart: unless-stopped`, a **`healthcheck:`**, and **resource limits**
  (`mem_limit`, `cpus`) so one app cannot starve `m3`;
- **log size**: no log is larger than **10 MB**, older history is discarded
  (author, 2026-11-15). `m3` enforces this as the Docker default
  (`/etc/docker/daemon.json`: `json-file`, `max-size 10m`, `max-file 1`,
  `live-restore`), so compose files set **no own `logging:`** block. File logs
  an app writes itself follow the same limit (logrotate `size`, `rotate 0`,
  `copytruncate`, as for the proxy's `access.log`).

## Secrets & .env handling

- The **repo** holds `docker-compose.yml` with `${VAR}` references only, plus a
  `.env.example` listing every key without values.
- **On `m3`** the values live host-side only (mode `600`), never committed:
  preferably in the deployed `docker-compose.yml` that the deploy script writes
  (the files sit side by side, so splitting adds little), or in `.env`.
- **On deploy, NEVER overwrite existing values.** Read what is already present,
  carry those values forward, and only prompt for keys that are new or missing.
- No secrets in git, ever (see [security.md](security.md)).

## Backup: the existing restic strategy

- **No new backup tool.** Every app with persisted data is integrated into the
  existing restic setup on `m3`: register it in `/usr/local/scripts/backup-system`
  (flag plus the stop/export steps it needs for a consistent copy). Nightly
  `/usr/local/scripts/backup` runs it; the remote copy follows via
  `backup-remote-sync`.
- A new app is not "deployed" until it is registered there.
- **Rollback** = previous image tag plus restore of `./data` from restic.

## Notifications & monitoring

- **No new tool.** Status and failure messages go via MQTT
  (`mosquitto.stroehmi.net:8883`) to Home Assistant, the same way the backup
  scripts report.
- The container `healthcheck` is the source of truth for "up"; a failing
  check is reported that way when the project needs alerting.

## Upgrades & data migration

- **Upgrading to the next version MUST always be clean and lossless.** Deploying
  the newer version (the project's deploy script: rebuild on `m3` + restart)
  must bring the app up on the **existing** data volume with no manual steps and
  no data loss — never a wipe, never a fresh-init that discards state.
- **Before a deploy that runs a migration**, the deploy script takes a restic
  snapshot of the app's `./data` with the existing restic setup, so a failed
  migration can be rolled back without losing a day.
- **Persisted state carries a schema version**, and startup runs any pending
  **migrations in order, idempotently**, before serving. A newer version reads
  and upgrades the previous version's on-disk data.
- **Never downgrade silently:** if the on-disk state is newer than the running
  binary understands, fail fast with a clear message instead of corrupting it.
- This is covered by an **automated upgrade test** (not just reasoning): boot the
  previous released version on a volume, then the new version on the *same*
  volume, and assert it comes up healthy with the data intact. Treat "can a user
  still upgrade cleanly?" as a first-class, always-considered concern (see the
  regression-safety rule in [testing.md](testing.md)).

## Logging

- Verbose logging to the **Docker container logs** is the default and is usually
  sufficient for debugging. Logs are in English, at most 10 MB (see above), and
  never contain secrets (see [security.md](security.md)).
