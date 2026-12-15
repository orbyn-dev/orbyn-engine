# Deployment

End-to-end guide for running `orbyn-engine` locally, on staging (`api-staging.orbyn.dev`, `log-staging.orbyn.dev`), and in production (`api.orbyn.dev`, `log.orbyn.dev`). Cross-repo product-line deployment docs live in [orbyn-doc](https://github.com/orbyn-dev/orbyn-doc) (`https://doc.orbyn.dev`).

## Overview & Environments

| Environment | Compose & script | Public hostnames | Loopback port | Mail mode |
| --- | --- | --- | --- | --- |
| Local | `compose.yaml` + `compose.local.yaml`, `scripts/local.sh` | none (loopback only) | `http://127.0.0.1:8080` | `log-codes` by default, optional [SMTP](mail.md) |
| Staging | `compose.staging.yaml` + `.env.staging`, `scripts/deploy-staging.sh` | `api-staging.orbyn.dev`, `log-staging.orbyn.dev` (`--smoke`) | `http://127.0.0.1:18080` (`18480` key service) | `log-codes` for internal testing; real SMTP before inviting testers |
| Production | `compose.staging.yaml` + `.env.staging` (production overrides), `scripts/deploy-staging.sh` | `api.orbyn.dev`, `log.orbyn.dev` | `http://127.0.0.1:18080` (`18480` key service) | Real SMTP required (`ORBYN_MAIL=` empty) |

Every published host port binds `127.0.0.1` only. Public traffic enters through a Cloudflare Zero Trust Tunnel.

## Local Development

```sh
scripts/local.sh setup    # build image and create .env.local with ORBYN_AUTH_SETUP (once)
scripts/local.sh up       # build if changed, create orbyn_local DB, start Postgres, API and worker
scripts/local.sh status   # container status and GET /health
scripts/local.sh down     # stop containers, keep data
scripts/local.sh reset    # drop orbyn_local DB; next `up` makes a fresh one
```

See [docs/local.md](local.md) for creating invites, reading `log-codes` from the worker log, and running `ORBYN_LOCAL_STACK=1` end-to-end tests.

## Staging Deployment

**Prerequisites:** Docker with Docker Compose, Python 3.9+ (`python3` or `python` on PATH) for mail validation, and bash (on Windows, run from Git Bash: `"C:\Program Files\Git\bin\bash.exe" ./scripts/deploy-staging.sh`).

1. Copy the template on the host (never commit `.env.staging`):

   ```sh
   cp .env.staging.example .env.staging
   ```

2. Generate `POSTGRES_PASSWORD` and add it to `.env.staging`:

   ```sh
   openssl rand -hex 24
   ```

3. Build the engine image and generate `ORBYN_AUTH_SETUP` once, then paste it into `.env.staging` (keep this secret backed up; use the [rotation procedure](auth-rotation.md) for existing accounts):

   ```sh
   docker compose --env-file .env.staging -f compose.staging.yaml build migrate
   docker compose --env-file .env.staging -f compose.staging.yaml run --rm --no-deps server auth-setup
   ```

4. Add `CLOUDFLARE_TUNNEL_TOKEN` to `.env.staging` (from Cloudflare Zero Trust; leave empty for loopback-only access).

5. Validate settings and preview the deploy plan without changing anything:

   ```sh
   ./scripts/deploy-staging.sh --check
   ```

6. Deploy:

   ```sh
   ./scripts/deploy-staging.sh
   ```

   Script flags:
   - `--check`: validate `.env.staging` and `compose.staging.yaml` and print the plan; changes nothing.
   - `--no-pull`: deploy the currently checked-out commit without running `git pull --ff-only`.
   - `--smoke`: also build and start the key service smoke profile (`keyservice`, `witness-1`, `witness-2`, SoftHSM, `ks-postgres`).
   - `--planner`: also pull, build, start, and check the optional legacy `planner` web app profile.

See [docs/staging.md](staging.md) for the invite-only beta checklist, invite commands, and key service `--smoke` verification steps.

## Production Deployment

Production uses `compose.staging.yaml` and `scripts/deploy-staging.sh` with production values in `.env.staging`:

```dotenv
ORBYN_ENV=production
ORBYN_SIGNUP=invite
ORBYN_ALLOWED_ORIGINS=https://account.orbyn.dev,https://planner.orbyn.dev,https://compute.orbyn.dev,https://engineer.orbyn.dev,https://notes.orbyn.dev,https://githubrecap.orbyn.dev,tauri://localhost,http://tauri.localhost,https://tauri.localhost
ORBYN_ACCOUNT_URL=https://account.orbyn.dev
ORBYN_KS_ALLOWED_ORIGINS=https://account.orbyn.dev

# Replace the encoded login, Google app password and sender. Keep ORBYN_MAIL empty.
ORBYN_MAIL=
ORBYN_SMTP_URL=smtp://relay%40example.com:REPLACE_WITH_ENCODED_APP_PASSWORD@smtp.gmail.com:587?tls=required
ORBYN_MAIL_FROM=Orbyn <reminders@example.com>
```

- **Sign-up gate:** keep `ORBYN_SIGNUP=invite` until open sign-up gates clear.
- **Real mail is enforced:** `server` and `worker` refuse to start with `ORBYN_MAIL=log-codes` when `ORBYN_ENV` is not `staging`, when `ORBYN_SIGNUP` is not `invite`, or when `ORBYN_ACCOUNT_URL` or `ORBYN_ALLOWED_ORIGINS` names any of the 10 `PRODUCTION_HOSTS` in `crates/orbyn-core/src/config.rs` (`api.orbyn.dev`, `account.orbyn.dev`, `engineer.orbyn.dev`, `planner.orbyn.dev`, `compute.orbyn.dev`, `notes.orbyn.dev`, `githubrecap.orbyn.dev`, `log.orbyn.dev`, `orbyn.dev`, `www.orbyn.dev`). Production also refuses `ORBYN_MAIL=log`. The deployment script checks for an explicit empty mode, relay URL and sender before replacing production containers. See [relay setup, tests and migration](mail.md) for the encoded login and app password.
- **Key service HSM:** `--smoke` uses SoftHSM with keys and PINs stored in Docker volumes on the host and is for smoke testing only. Production key service requires a real HSM module and off-host keys.

## Environment Variables Reference

All variables read from `.env.staging` by `compose.staging.yaml` and `scripts/deploy-staging.sh`:

| Variable | Required | Staging default | Purpose |
| --- | --- | --- | --- |
| `POSTGRES_PASSWORD` | Yes | — | Postgres `orbyn` role password (`openssl rand -hex 24`, URL-safe) |
| `ORBYN_AUTH_SETUP` | Yes | — | OPAQUE server setup secret from `server auth-setup` (shared by `server` and `worker`) |
| `ORBYN_MAIL` | Production (`ORBYN_MAIL=`) | `log-codes` | Set empty (`ORBYN_MAIL=`) to disable log-codes and enable SMTP |
| `ORBYN_SMTP_URL` | Production / real mail | empty | [Authenticated SMTP URL](mail.md) with required STARTTLS and a Google app password |
| `ORBYN_MAIL_FROM` | With `ORBYN_SMTP_URL` | empty | Approved sender (`Orbyn <reminders@example.com>`), independent of the relay login |
| `CLOUDFLARE_TUNNEL_TOKEN` | For public access | empty | Cloudflare Tunnel token; enables the `tunnel` profile when set |
| `ORBYN_ENV` | Optional | `staging` | Environment name (`staging` or `production`) |
| `ORBYN_SIGNUP` | Optional | `invite` | Sign-up mode (`invite` or `open`) |
| `ORBYN_ALLOWED_ORIGINS` | Optional | `https://account-staging.orbyn.dev,https://planner-staging.orbyn.dev,https://compute-staging.orbyn.dev,https://engineer-staging.orbyn.dev,tauri://localhost,http://tauri.localhost,https://tauri.localhost` | Comma-separated CORS origins allowed by the engine API |
| `ORBYN_ACCOUNT_URL` | Optional | `https://account-staging.orbyn.dev` | Account site base URL for deletion-email cancel links |
| `ORBYN_KS_ALLOWED_ORIGINS` | Optional (`--smoke`) | `https://account-staging.orbyn.dev` | Allowed CORS origins for the key service public API |
| `ORBYN_INTERNAL_ADDR` | Optional | empty | Private listener bind address inside `server` (e.g. `0.0.0.0:8081`); must be paired with `ORBYN_INTERNAL_TOKEN` |
| `ORBYN_INTERNAL_TOKEN` | With `ORBYN_INTERNAL_ADDR` | empty | Shared secret checked via `x-orbyn-internal-token` (`openssl rand -hex 32`) |
| `SERVER_PORT` | Optional | `18080` | Loopback host port (`127.0.0.1:${SERVER_PORT}:8080`) |
| `CLOUDFLARED_IMAGE` | Optional | `cloudflare/cloudflared:latest` | `cloudflared` container image |
| `PLANNER_PORT` | Optional (`--planner`) | `18081` | Loopback host port for legacy planner (`127.0.0.1:${PLANNER_PORT}:8080`) |
| `PLANNER_DIR` | Optional (`--planner`) | `../orbyn-planner` | Path to `orbyn-planner` checkout for `--planner` |
| `PLANNER_GIT_SHA` | Optional (`--planner`) | `dev` | Build arg set automatically by `deploy-staging.sh --planner` |
| `KS_OWNER_PASSWORD` | With `--smoke` | — | Key service Postgres owner role password (`openssl rand -hex 24`) |
| `KS_RUNTIME_PASSWORD` | With `--smoke` | — | Key service Postgres runtime role password (`openssl rand -hex 24`) |
| `KS_HSM_PIN` | With `--smoke` | — | SoftHSM user PIN (`openssl rand -hex 12`) |
| `KS_HSM_SO_PIN` | With `--smoke` | — | SoftHSM security officer PIN (`openssl rand -hex 12`) |
| `KS_PUBLIC_PORT` | Optional (`--smoke`) | `18480` | Loopback host port for key service public API (`127.0.0.1:${KS_PUBLIC_PORT}:8480`) |

Fixed in `compose.staging.yaml`: `ORBYN_CLIENT_IP_HEADER=cf-connecting-ip`, `ORBYN_LOG=info`, `ORBYN_KS_CLIENT_IP_HEADER=cf-connecting-ip`, `ORBYN_KS_WITNESS_THRESHOLD=2`, `ORBYN_KS_LOG_KEY_VERSION=1`, `ORBYN_KS_HEAD_INTERVAL_SECS=60`.

## Cloudflare Tunnel & Private Networking

No inbound ports are opened on the host firewall; every published port binds `127.0.0.1` only. `cloudflared` connects outbound to Cloudflare and forwards to container names inside Compose networks:

| Environment | Public hostname | Target service | Profile |
| --- | --- | --- | --- |
| Staging | `api-staging.orbyn.dev` | `http://server:8080` | default |
| Staging | `log-staging.orbyn.dev` | `http://keyservice:8480` | `smoke` |
| Production | `api.orbyn.dev` | `http://server:8080` | default |
| Production | `log.orbyn.dev` | `http://keyservice:8480` | key service |

- **Client IP headers:** `ORBYN_CLIENT_IP_HEADER=cf-connecting-ip` on `server` and `ORBYN_KS_CLIENT_IP_HEADER=cf-connecting-ip` on `keyservice` read the visitor IP from Cloudflare. `keyservice` joins `[ks, ks-public]` while `server` stays off `ks-public`, so the engine cannot reach `keyservice:8480` or forge `cf-connecting-ip`.
- **Sibling service private network:** `compose.staging.yaml` creates `orbyn-engine-staging_internal` (`internal: true`). `server` attaches to `[default, internal]` while `cloudflared` attaches to `[default, ks-public]` only and never joins `internal`. Setting both `ORBYN_INTERNAL_ADDR=0.0.0.0:8081` and `ORBYN_INTERNAL_TOKEN` (`openssl rand -hex 32`) enables `POST http://server:8081/internal/v1/sessions/check` for sibling services such as `orbyn-compute` with no host port published. `scripts/deploy-staging.sh` refuses to start if either variable is set without the other.

## Database Migrations, Backups, Restore & Rollback

Below, `dc` is `docker compose --env-file .env.staging -f compose.staging.yaml`.

### Migrations

`scripts/deploy-staging.sh` runs migrations automatically before starting `server` and `worker`. To run them manually:

```sh
dc run --rm migrate
```

Applied migrations in `migrations/` are immutable (enforced by CI).

### Backups

Dump Postgres in custom format (`-Fc`):

```sh
dc exec -T postgres pg_dump -U orbyn -Fc orbyn > "orbyn-$(date -u +%Y%m%dT%H%M%SZ).dump"
```

Store `ORBYN_AUTH_SETUP` separately in a secret manager. Use the [rotation procedure](auth-rotation.md) before changing any setup on an existing deployment. Never run `docker compose down -v` on staging or production (it deletes the Postgres volume).

### Restore

Stop `server` and `worker`, restore the dump, verify migrations, and restart:

```sh
dc stop server worker
dc exec -T postgres pg_restore --clean --if-exists -U orbyn -d orbyn < orbyn-YYYYMMDDTHHMMSSZ.dump
dc run --rm migrate
dc up -d --wait server worker
```

### Rollback

Check out the previous commit or tag and redeploy without pulling:

```sh
git checkout <tag-or-commit>
./scripts/deploy-staging.sh --no-pull
```

If rolling back past a schema-breaking migration, restore the matching Postgres backup before starting `server` and `worker`.

## Health Checks & Verification

### Engine API

Loopback (expects HTTP `200` and `{"status":"ok","version":"0.1.0","database":"ok"}`):

```sh
curl -fsS -i http://127.0.0.1:18080/health
```

Public tunnel:

```sh
curl -fsS -i https://api-staging.orbyn.dev/health
curl -fsS -i https://api.orbyn.dev/health
```

### Key Service Public API (`--smoke` or key service deployment)

```sh
curl -sS -o /dev/null -w '%{http_code}\n' http://127.0.0.1:18480/v1/keys                 # 200
curl -sS -i http://127.0.0.1:18480/v1/log/head                                          # 200 after 60s (503 before first head)
curl -sS -o /dev/null -w '%{http_code}\n' http://127.0.0.1:18480/internal/v1/service-keys  # 404
```

Run the same three checks against `https://log-staging.orbyn.dev` (or `https://log.orbyn.dev`) to verify the tunnel route.

### Internal Session Check (`orbyn-engine-staging_internal`)

From a sibling container attached to `orbyn-engine-staging_internal`:

```sh
# Without x-orbyn-internal-token -> 401
curl -sS -o /dev/null -w '%{http_code}\n' \
  -H 'content-type: application/json' \
  -d '{"token":"<session-token>"}' \
  http://server:8081/internal/v1/sessions/check

# With valid x-orbyn-internal-token and active session token -> 200
curl -sS -i \
  -H 'content-type: application/json' \
  -H "x-orbyn-internal-token: $ORBYN_INTERNAL_TOKEN" \
  -d '{"token":"<session-token>"}' \
  http://server:8081/internal/v1/sessions/check
```

### Container Status & Logs

```sh
docker compose --env-file .env.staging -f compose.staging.yaml ps
docker compose --env-file .env.staging -f compose.staging.yaml logs -f server worker
```

## Compute Web sign-in

Apply Engine migrations and deploy compatible Account and Compute services before enabling this integration. In the **server** environment, set the exact pair below. The final slash on the callback is required. The local Compose profile uses staging mode.

| `ORBYN_ENV` | `ORBYN_ACCOUNT_URL` | `ORBYN_COMPUTE_WEB_REDIRECT_URI` |
| --- | --- | --- |
| staging, local | `http://127.0.0.1:5174` | `http://127.0.0.1:19090/` |
| staging, hosted | `https://account-staging.orbyn.dev` | `https://compute-staging.orbyn.dev/` |
| production | `https://account.orbyn.dev` | `https://compute.orbyn.dev/` |

Include both browser origins without trailing slashes in `ORBYN_ALLOWED_ORIGINS`. Require the [private listener](staging.md#private-internal-listener-orbyn-compute) with `ORBYN_INTERNAL_ADDR` and a nonempty `ORBYN_INTERNAL_TOKEN` shared only with Hub. Do not publish its port. The local and staging Compose files pass the callback through to the server. Recreate the server and check the [authorization flow](architecture.md#compute-web-authorization) from a trusted device. The dashboard must lose access after Account signs out. Clear the callback and recreate the server to disable authorization and grant checks. Allow outstanding grants to expire before reenabling after an incident.
