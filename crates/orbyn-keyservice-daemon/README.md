# orbyn-keyservice-daemon

The key service's mutual-TLS internal API (`ORBYN_KS_INTERNAL_BIND`), the separate public transparency-log API on its own plain-HTTP listener (`ORBYN_KS_PUBLIC_BIND`, `/v1/log/*` and `/v1/keys`), the head publisher, the audit sink and the `orbyn-keyservice` CLI (`serve`, `migrate`, `init`, `init-log-key`). Each internal endpoint checks the client certificate's name; both route tables (`api::routes` and `public::routes`) are the whole surface and tests list them. No endpoint opens an envelope, derives a secret, returns a private key or signs caller-chosen bytes.
