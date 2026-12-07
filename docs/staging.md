# Staging for the invite-only beta

One Docker host (the Windows test server, under Git Bash) runs the engine, and a Cloudflare tunnel brings in `api-staging.orbyn.dev` (and `log-staging.orbyn.dev` with the `smoke` profile). For the end-to-end deployment guide covering local, staging and production, see [deployment.md](deployment.md). The web apps (`account`, `planner`, `compute`, `engineer`) run in their own stacks; the legacy `planner` service in `compose.staging.yaml` is off by default (`profiles: [planner]`) and opt-in via `./scripts/deploy-staging.sh --planner`. No port is open: everything is published on `127.0.0.1` only.

**Needs before the beta works end to end:** invite-only sign-up (`ORBYN_SIGNUP`, `orbyn invite`) and the staging mail mode (`ORBYN_MAIL=log-codes`), both merged into the engine; and the key service's head publisher (`#75`), merged into `main`. If you use the optional `--planner` profile, check out `orbyn-planner` next to this repository. Real email before any tester is invited is a gate (see [Email codes](#email-codes)).

## What runs

| Service | What | Host port |
| --- | --- | --- |
| `postgres` | Postgres 17, password from `.env.staging`, named volume, no published port | none |
| `migrate` | `orbyn migrate`, then exits | none |
| `server` | `orbyn serve`, the API (attached to `default` and private `internal` networks) | `127.0.0.1:18080` |
| `worker` | `orbyn worker`, background jobs and mail | none |
| `planner` | optional legacy web app, profile `planner` (`--planner`), built with `https://api-staging.orbyn.dev` | `127.0.0.1:18081` |
| `cloudflared` | the tunnel, profile `tunnel` (attached to `default` and `ks-public` only, never `internal`) | none |
| `ks-postgres`, `ks-setup`, `ks-migrate`, `keyservice`, `witness-1`, `witness-2` | key service smoke test, profile `smoke` | `127.0.0.1:18480` (`keyservice`) |

orbyn.dev uses `127.0.0.1:8080` on the same host, which is why these ports differ. Staging settings that are not secrets default in `compose.staging.yaml` and can be overridden in `.env.staging` (including for production):

| Setting | Default |
| --- | --- |
| `ORBYN_ALLOWED_ORIGINS` | `https://account-staging.orbyn.dev,https://planner-staging.orbyn.dev,https://compute-staging.orbyn.dev,https://engineer-staging.orbyn.dev,tauri://localhost,http://tauri.localhost,https://tauri.localhost` |
| `ORBYN_CLIENT_IP_HEADER` | `cf-connecting-ip` (every request comes through the tunnel) |
| `ORBYN_ACCOUNT_URL` | `https://account-staging.orbyn.dev` |
| `ORBYN_KS_ALLOWED_ORIGINS` | `https://account-staging.orbyn.dev` (key service public API, `smoke` profile) |
| `ORBYN_MAIL` | `log-codes` (staging only: nothing is sent; each address and code goes to the log) |
| `ORBYN_ENV` | `staging` |
| `ORBYN_SIGNUP` | `invite` |
| `ORBYN_INTERNAL_ADDR` | empty (optional private bind inside the container, e.g. `0.0.0.0:8081`) |
| `ORBYN_INTERNAL_TOKEN` | empty (required whenever `ORBYN_INTERNAL_ADDR` is set) |

Everything else (`ORBYN_DATABASE_POOL_SIZE`, `ORBYN_PURGE_AFTER_DAYS`, the upload caps) keeps its default. Do not set `ORBYN_SMTP_URL` while `ORBYN_MAIL=log-codes`.

### Private internal listener (`orbyn-compute`)

`compose.staging.yaml` defines an isolated `internal` network (`internal: true`, creating `orbyn-engine-staging_internal`) that `server` joins and `cloudflared` never joins. No host port is published for it. To let a sibling stack such as `orbyn-compute` call `POST http://server:8081/internal/v1/sessions/check` over `orbyn-engine-staging_internal`, set both `ORBYN_INTERNAL_ADDR=0.0.0.0:8081` and `ORBYN_INTERNAL_TOKEN` (`openssl rand -hex 32`) in `.env.staging`. `./scripts/deploy-staging.sh` refuses to run if either is set without the other so staging and production never open an unauthenticated internal listener.

## Cloudflare (Anh)

Make a tunnel named `orbyn-staging`, separate from orbyn.dev's, and copy its token into `.env.staging`. Add the engine's public hostname on the `orbyn.dev` zone:

| Hostname | Service | Profile |
| --- | --- | --- |
| `api-staging.orbyn.dev` | `http://server:8080` | default |
| `log-staging.orbyn.dev` | `http://keyservice:8480` | `smoke` |

The web apps (`account-staging`, `planner-staging`, `compute-staging`, `engineer-staging`) run in their own stacks and tunnels (or, if using the optional `--planner` profile, `planner:8080`). Container ports are reached by name inside the staging compose network. orbyn.dev's tunnel is not touched.

`log-staging.orbyn.dev` -> `http://keyservice:8480` is the key service's public listener only; the internal mutual-TLS API (port 8443) has no route through the tunnel and no published port. The key service is on its own `ks` network (with its database) and on `ks-public`, which only `cloudflared` shares, and not on the default network: the record server cannot reach port 8480, so it cannot send a forged `cf-connecting-ip`. Production uses `log.orbyn.dev` the same way.

## Settings

```sh
cp .env.staging.example .env.staging     # on the host, never committed, never sent through chat
```

| Variable | How to make it |
| --- | --- |
| `POSTGRES_PASSWORD` | `openssl rand -hex 24` |
| `ORBYN_AUTH_SETUP` | once, after `docker compose --env-file .env.staging -f compose.staging.yaml build migrate`: `docker compose --env-file .env.staging -f compose.staging.yaml run --rm --no-deps server auth-setup`. Never make a new one after sign-ups exist: every password stops working. |
| `CLOUDFLARE_TUNNEL_TOKEN` | the staging tunnel's token from Cloudflare. Empty means no tunnel. |
| `ORBYN_ENV`, `ORBYN_SIGNUP`, `ORBYN_ALLOWED_ORIGINS`, `ORBYN_ACCOUNT_URL`, `ORBYN_KS_ALLOWED_ORIGINS` | optional overrides; staging defaults apply when empty (see `.env.staging.example` for production examples) |
| `ORBYN_INTERNAL_ADDR`, `ORBYN_INTERNAL_TOKEN` | optional internal listener for sibling services (`0.0.0.0:8081` + `openssl rand -hex 32`); must be set together |
| `SERVER_PORT`, `CLOUDFLARED_IMAGE`, `KS_PUBLIC_PORT` | optional; defaults `18080`, `cloudflare/cloudflared:latest`, `18480` (the key service public API, smoke profile) |
| `PLANNER_PORT`, `PLANNER_DIR` | `--planner` profile only; defaults `18081`, `../orbyn-planner` |
| `KS_OWNER_PASSWORD`, `KS_RUNTIME_PASSWORD` | smoke only: `openssl rand -hex 24` each |
| `KS_HSM_PIN`, `KS_HSM_SO_PIN` | smoke only: `openssl rand -hex 12` each |

## Deploy

```sh
"C:\Program Files\Git\bin\bash.exe" ./scripts/deploy-staging.sh
```

`--check` lists the plan and validates the settings and changes nothing; `--no-pull` deploys what is checked out; `--planner` also pulls, builds, starts and checks the optional planner profile; `--smoke` also starts the key service profile. By default the script reads `.env.staging` without sourcing it, pulls this checkout, builds the engine image, applies the migrations, starts `server` and `worker` and then the tunnel, and checks `/health` on `127.0.0.1`.

Below, `dc` is `docker compose --env-file .env.staging -f compose.staging.yaml`.

## Invites and codes

Make invites on the host. Each code is printed once and is in no log and no table, so copy it when it appears:

```sh
dc run --rm --no-deps server invite create --count 3 --label beta-1
dc run --rm --no-deps server invite list
```

### Email codes

With `ORBYN_MAIL=log-codes` the worker sends nothing. Each message's address and code is written to the worker log, with a warning on every line:

```sh
dc logs -f worker
```

The server and the worker refuse to start in this mode (Account Designs, em-ops-log-codes) unless `ORBYN_ENV=staging` and `ORBYN_SIGNUP=invite` are both set. They also refuse if the account URL or the allowed origins name a production host (`orbyn.dev`, `www.orbyn.dev`, `api.orbyn.dev`, `account.orbyn.dev`, `engineer.orbyn.dev`, `planner.orbyn.dev`, `compute.orbyn.dev`, `notes.orbyn.dev`, `githubrecap.orbyn.dev`, or `log.orbyn.dev`). Never use this mode anywhere else. Plain `log` mode never writes an address or a code.

### Before any tester is invited: real mail

`log-codes` is for our own testing only. **Before the first beta tester gets an invite**, staging (or production) must send real mail as `Orbyn <hello@orbyn.dev>`. The provider is [Resend](https://resend.com), over SMTP. Do each step yourself; the secrets never go through chat.

1. **Account.** Sign up at resend.com with an address you control, and turn on two-factor sign-in in the account settings.
2. **Add the domain.** Dashboard > Domains > Add Domain. Name: `orbyn.dev` (the root, not a subdomain: the mail is sent *from* `hello@orbyn.dev`, and Resend only sends from a domain you verified). Leave the return path at its default (`send`). Resend then shows a **Records** tab with the exact records for this domain. Use those values, character for character.
3. **DNS in Cloudflare** (orbyn.dev > DNS > Records). Add what the Records tab shows. It is three records, all on names that Cloudflare Email Routing does not use, so `hello@orbyn.dev` keeps receiving mail:
   - **DKIM:** a TXT record at `resend._domainkey` (the value starts `p=`).
   - **Return path, mail exchanger:** an MX record at `send`, priority 10, pointing at the `feedback-smtp...amazonses.com` host the tab names.
   - **Return path, SPF:** a TXT record at `send`, `v=spf1 include:amazonses.com ~all`.
   - Set **Proxy status to DNS only** (grey cloud) on every one; Cloudflare must not proxy them.
   - **Do not touch the SPF record on `orbyn.dev` itself.** Cloudflare Email Routing's SPF stays. Resend needs none on the root, because the return path is `send.orbyn.dev`.
   - **DMARC:** add a TXT record at `_dmarc`, `v=DMARC1; p=none; rua=mailto:hello@orbyn.dev`. If a `_dmarc` record already exists, edit it; there can be one. Start at `p=none`, and move to `p=quarantine`, then `p=reject`, once the reports and the header check below are clean.
   - In Resend press **Verify DNS Records**. It usually takes 15 minutes, and can take up to 72 hours. `dns.email` shows what Cloudflare is serving.
4. **API key.** Resend > API Keys > Create, permission **Sending access**, limited to the `orbyn.dev` domain. Copy it once; it is the SMTP password.
5. **Settings on the staging host**, in `.env.staging` (never in chat, a ticket or git):
   ```
   ORBYN_MAIL=
   ORBYN_SMTP_URL=smtps://resend:<the API key>@smtp.resend.com:465
   ORBYN_MAIL_FROM=Orbyn <hello@orbyn.dev>
   ```
   The empty `ORBYN_MAIL=` line turns the log-codes mode off (left out, it stays on). If the key ever has characters other than letters and digits, write them as `%xx`. Then restart the server and the worker: `dc up -d server worker`.
6. **Check the headers.** Sign up with an invite using a Gmail address you control. In Gmail open the message > ⋮ > **Show original**. It must say `SPF: PASS`, `DKIM: PASS` and `DMARC: PASS`, with `Return-Path` at `send.orbyn.dev` and the `From` as `Orbyn <hello@orbyn.dev>`. If any fails, do not invite anyone: re-check the records against the Records tab. Check one more address on another provider (Outlook or iCloud) and the spam folder.
7. **Replies.** The `From` is `hello@orbyn.dev`, so a reply goes to Cloudflare Email Routing and reaches whoever that forwards to. Send yourself one and reply to it.

The record names above follow Resend's documentation for a root domain with the default return path. The values are made per domain in the dashboard, so the Records tab always wins over this list.

## End-to-end checklist

1. Create an invite (above).
2. Open `https://account-staging.orbyn.dev`, sign up with the invite.
3. Enter the email code from the worker log.
4. Sign out, sign in.
5. Pair a second device: approve it from the first with the six digits.
6. Make a change on one device; it appears on the other (sync).
7. Export the account's data.
8. Turn on two-step sign-in; sign out and in with the code, then with a recovery code.
9. Delete the account. Its devices answer "account deleted" on their next call, and the address can sign up again with a new invite.
10. Start over: sign up with a second invite, leave the account unused, open the delete-unused link from its email, and check the invite works again (`orbyn invite list` shows it Active).
11. Restart: `dc restart`, then `dc down && dc up -d` (never `down -v`). Sign in again; the data is there.

## Smoke: key service

Optional and separate from the beta. `./scripts/deploy-staging.sh --smoke` builds `docker/keyservice.Dockerfile`, makes the certificates, a SoftHSM token and the witness keys (one-shot `ks-setup`), migrates the key service's own database, and starts the key service and two witnesses. SoftHSM is software: do not use this for real keys. The head publisher (`#75`) is merged and runs inside `orbyn-keyservice serve` whenever witness settings are configured.

```sh
ks="dc --profile smoke exec keyservice curl -sS -w '\n%{http_code}\n' --cacert /pki/ca.pem --cert /pki/client.pem --key /pki/client.key"
id=$(openssl rand -hex 16)
```

1. **Create or get.** `$ks -H 'content-type: application/json' -d "{\"account_id\":\"$id\"}" https://localhost:8443/internal/v1/service-keys` answers 201 with a key; the same call again answers 200 with the same key.
2. **Get.** `$ks https://localhost:8443/internal/v1/service-keys/$id` answers 200.
3. **Retire.** `$ks -X DELETE https://localhost:8443/internal/v1/service-keys/$id`; then creating for `$id` answers 409 `service_key_retired`.
4. **Heads.** Wait one interval (60 seconds), then `dc --profile smoke exec keyservice curl -sS -o /dev/null -w '%{http_code}\n' http://127.0.0.1:8481/v1/cosignature` (and `8482`) answers 200: each witness holds a cosigned head.
5. **SIGHUP.** `dc --profile smoke run --rm ks-setup renew-cert`, then `dc --profile smoke kill -s HUP keyservice`. `dc --profile smoke logs keyservice` shows "reloaded the certificates", and step 1 still works.

Stop it with `dc --profile smoke down`; add `-v` only to throw the smoke data away.

### The public API on staging

With the smoke profile up and the `log-staging.orbyn.dev` route in place (the key service sets `ORBYN_KS_PUBLIC_BIND=0.0.0.0:8480`, `ORBYN_KS_CLIENT_IP_HEADER=cf-connecting-ip` and `ORBYN_KS_ALLOWED_ORIGINS=https://account-staging.orbyn.dev`):

1. `curl -sS -o /dev/null -w '%{http_code}\n' http://127.0.0.1:18480/v1/keys` answers 200 (the port is published on loopback only; `KS_PUBLIC_PORT` changes it).
2. Before the first head is published `curl -sS -i http://127.0.0.1:18480/v1/log/head` answers 503 `no_published_head` with `Retry-After: 60`; after one interval (60 seconds) with the witnesses up it answers 200 with a head and two cosignatures.
3. `curl -sS -o /dev/null -w '%{http_code}\n' http://127.0.0.1:18480/internal/v1/service-keys` answers 404: no internal path is served here.
4. Through the tunnel the same three checks against `https://log-staging.orbyn.dev`.

## If a database was made before the invite gate merged

An earlier branch of the invite migration (`0016`) was edited before it merged. A database that ran that branch refuses to migrate with `VersionMismatch(16)`. Recreate it: nothing on staging is worth keeping before the first beta. From the first beta on, an applied migration is never edited, and a CI check enforces that.
