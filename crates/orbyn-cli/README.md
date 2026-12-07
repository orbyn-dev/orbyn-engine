# orbyn-cli

The `orbyn` binary: `serve` (the HTTP API, plus the optional private internal listener when `ORBYN_INTERNAL_ADDR` is set), `worker`, `migrate`, `health`, `invite` (`create`, `list`, `revoke`), `keyservice init`, and `auth-setup`, which prints a new sign-in secret for `ORBYN_AUTH_SETUP`. One Docker image runs every role.
