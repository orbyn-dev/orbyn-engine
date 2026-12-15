# orbyn-engine

The core every Orbyn app shares, open source under MIT or Apache 2.0, your choice: one account, encrypted sync and the keychain under every Orbyn app. Orbyn Planner, Orbyn Engineering (`orbyn-engineering`, `orbyn-device-client`) and Orbyn Compute (`compute` device app and internal session check) build on it; Orbyn Notes and Orbyn Studio are planned to join. It has two halves: the device core that every app embeds, which keeps everything on the device and syncs it encrypted end to end, and the server, which holds accounts, encrypted records and keys and ships as one Docker image.

**Private by design · Local first · One account · Agent ready.** Records are encrypted on the device before upload, every device works offline and keeps a full copy, one account signs in across Orbyn apps, and connected-app grants that agents reach only with the person's control are planned.

Status: no public release yet (early / invite-only beta stage, with Git tags up to `engine-v0.2.4` for consuming apps).

| Area | Status |
| --- | --- |
| Accounts, trusted devices, two-factor, email verification, account deletion, invites | Built (per-prefix throttle and proof of work are built; sign-up defaults to `invite` for the beta, and [#66](https://github.com/orbyn-dev/orbyn-engine/issues/66) gates open sign-up on real Standard protection and recovery) |
| Zones, records, change tokens, live sync, the keychain | Built |
| Native device client (`orbyn-device-client`) and Engineering settings (`orbyn-engineering`) | Built ([docs/device-client.md](docs/device-client.md), [docs/engineering.md](docs/engineering.md)) |
| Internal session check (`POST /internal/v1/sessions/check`) and `compute` app label | Built |
| Signed protection setting (Standard or Advanced) | Built (switching to Advanced deletes service envelopes and queues key retirement) |
| Key service: HSM boundary, service envelopes, transparency log, head publisher, public API, cosigning witness, client verification and Standard escrow | Built (off-machine audit sink and Advanced-to-Standard key generations remain open) |
| Account recovery (Standard protection) | Planned (designed in [docs/key-service.md](docs/key-service.md) and [docs/key-service-recovery.md](docs/key-service-recovery.md)) |
| Sharing lists and projects | Planned (designed in [docs/sharing.md](docs/sharing.md)) |
| Connected-app grants for other Orbyn apps | Planned |
| Advanced protection: recovery key, recovery contacts, web approval | Planned |

Product-line documentation lives in [orbyn-doc](https://github.com/orbyn-dev/orbyn-doc) (setup, architecture, contributor guides and repository links), and design artifacts live in [orbyn-designs](https://github.com/orbyn-dev/orbyn-designs). Internal product, platform and hosting plans stay unlinked. Hostnames: `api.orbyn.dev`, `api-staging.orbyn.dev`, `log.orbyn.dev` and `log-staging.orbyn.dev`.

## Layout

- `crates/`: the Rust workspace ([crates/README.md](crates/README.md) lists every crate and allowed dependency direction; each crate's README says what it owns).
- `migrations/`: Postgres schema, applied by `orbyn migrate`.
- `docker/`, `compose.yaml`, `compose.local.yaml`, `compose.staging.yaml`: the container images and the local and staging stacks.
- `scripts/`: `local.sh`, `deploy-staging.sh`, and structure, licence, migration, title and commit-trailer check scripts.
- `docs/`:
  - [architecture.md](docs/architecture.md): the contract. Its rules change in the same commit as the code.
  - [deployment.md](docs/deployment.md): end-to-end deployment guide for local, staging (`api-staging.orbyn.dev`), and production (`api.orbyn.dev`).
  - [local.md](docs/local.md) and [staging.md](docs/staging.md): running the local and staging stacks.
  - [device-client.md](docs/device-client.md) and [engineering.md](docs/engineering.md): the native device client and Engineering settings sync.
  - [key-service.md](docs/key-service.md), [key-service-3c.md](docs/key-service-3c.md) and [key-service-recovery.md](docs/key-service-recovery.md): Standard protection, the transparency log, witness and recovery contract.
  - [sharing.md](docs/sharing.md): planned list and project sharing design.

## How Engine connects to Compute

```mermaid
flowchart LR
    Client[Account and device apps] -->|HTTPS| API[Engine API]
    Hub[Compute Hub] -->|Private POST /internal/v1/sessions/check| API
    Hub --> ComputeDB[(Compute database)]
    API -->|Accounts and sealed jobs| EngineDB[(Engine Postgres)]
    EngineDB -->|Claim jobs| Worker[Engine worker]
    Worker -->|STARTTLS then SMTP authentication| Relay[Gmail SMTP]
    Relay --> Inbox[Recipient inbox]
```

Compute Hub checks sessions over the private listener. Each service owns its own database. Enable the [private listener](docs/staging.md#private-internal-listener-orbyn-compute) only when needed and keep its token separate from SMTP credentials.

## Install and run locally

Install Docker with Compose and start the Docker daemon. From the checkout, run setup once to build the image and generate the local sign-in secret. Keep `.env.local` private and reuse it on subsequent starts.

```bash
scripts/local.sh setup && scripts/local.sh up
```

Local development logs verification codes by default. To deliver through [Gmail SMTP](docs/mail.md), configure the worker before starting the stack. The guide covers setup, tests, and migration from another provider.

See [docs/local.md](docs/local.md) for invites and email codes. Check the API with `scripts/local.sh status`.

Alternatively, for the base Compose file alone, set SMTP and the shared `ORBYN_AUTH_SETUP` in the ignored `.env` before starting it. Use one stack at a time. The local helper reads `.env.local` and uses a separate database.

```bash
docker compose up -d
curl http://127.0.0.1:8080/health
```

For `cargo test` with the Postgres tests: `docker compose up -d postgres`, then
`DATABASE_URL=postgres://orbyn@127.0.0.1:5432/orbyn cargo test --workspace -- --include-ignored`.

## Deployment

See [docs/deployment.md](docs/deployment.md) for the end-to-end deployment guide (environments, `.env.staging` reference, production overrides, Cloudflare Tunnel, private networking, backups, rollback, and health checks). Stack-specific details live in [docs/local.md](docs/local.md) and [docs/staging.md](docs/staging.md); cross-repo product-line deployment docs live in [orbyn-doc](https://github.com/orbyn-dev/orbyn-doc).

## Checks

```bash
python3 scripts/check_structure.py
cargo fmt --all --check && cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace
```

## Licence

Open source: MIT or Apache 2.0, your choice (`MIT OR Apache-2.0`), for every crate, the server included. See [LICENSE-MIT](LICENSE-MIT) and [LICENSE-APACHE](LICENSE-APACHE).

Each crate's `Cargo.toml` names its licence, and CI checks that every crate does (`scripts/check_licence.py`).

The Orbyn name and logo are trademarks and are not licensed; a fork must use another name. Outside contributions require agreeing to the [Orbyn Individual Contributor Licence Agreement](https://github.com/orbyn-dev/.github/blob/main/CLA.md) (version 0.1, checked on pull requests by `.github/workflows/cla.yml`; see [docs/contributor-licence-agreement.md](docs/contributor-licence-agreement.md) for the earlier proposal) and following [CONTRIBUTING.md](CONTRIBUTING.md).
