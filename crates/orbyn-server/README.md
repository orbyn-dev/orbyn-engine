# orbyn-server

The HTTP API on axum: `/health`, `/ready`, the `/v1` account, invite-check (`/v1/invites/check`), session and device routes with the bearer-token extractor, the `/v1/zones` record store routes, the `/v1/keychain/*` routes, `/v1/feeds/fetch`, the `/v1/sync` WebSocket, CORS, a 64 KiB body limit (6 MiB for uploads) and request tracing. Thin: parsing, auth and mapping only.

When `ORBYN_INTERNAL_ADDR` is set, `internal_router` serves a separate private-network-only listener (`POST /internal/v1/sessions/check`, 4 KiB body limit, optional `ORBYN_INTERNAL_TOKEN` checked via `x-orbyn-internal-token`), never mounted on the public router.

[Compute Web authorization](../../docs/architecture.md#compute-web-authorization) adds opt-in `/v1/oauth/` routes. The separate private `POST /internal/v1/sessions/check-compute-web` endpoint requires an internal credential and returns no device keys.
