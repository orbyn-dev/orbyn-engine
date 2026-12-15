# Private Engine diagnostics

This prototype runs on the Engine host, inside the server container when using Docker. It adds no public listener. Never publish the internal port or route it through Cloudflare. Only use the CLI with a trusted local listener in the same network namespace. Anyone with Docker administration access already controls that container. Do not grant Docker access for support.

## Enable on one isolated environment

1. Apply migration 0026 with `orbyn migrate`. Set `ORBYN_ENV` to `staging` or `production`. Use different databases, credentials and machines.
2. On the server keep the existing private `ORBYN_INTERNAL_ADDR` and independent `ORBYN_INTERNAL_TOKEN`. For a standalone server use a loopback address such as `127.0.0.1:8081`. For Docker keep the listener private and reachable via IPv4 loopback inside the container. Set `ORBYN_SUPPORT_REFERENCES=1` only when device confirmation references are needed.
3. In a secret manager create a different random 32-byte credential per operator, environment and permission. Encode it as unpadded base64url. Only the operator needs the encoded token. Compute the server verifier as unpadded base64url of SHA-256 over the UTF-8 string `orbyn/operator/v1:<environment>:<encoded-token>`. Never use an account or internal token.
4. Set server-only `ORBYN_OPERATORS` to comma-separated entries like `staging:ops_1:health.read:<verifier>` or `staging:ops_2:support.read:<verifier>`. Use pseudonyms starting with a lowercase letter, then lowercase letters, digits, hyphens or underscores, at most 24 characters. Give each operator the minimum role. Restart every server replica. Setting the variable to empty and restarting removes the routes. Remove or replace individual entries and restart to revoke or rotate credentials.

## Run a check

Pipe the encoded credential directly from a secret manager as the first input line. For a support request add the temporary reference as a second line using private input. Close the pipe after the last line. The CLI refuses interactive input. Never type either value in a command, put it in a URL or capture stdin. Disable terminal recording and shell tracing.

```text
orbyn operator --environment staging --port 8081 health
orbyn operator --environment staging --port 8081 approval_code
orbyn operator --environment staging --port 8081 approval_link
```

The client posts to `/internal/v1/operator/{purpose}` over IPv4 loopback with redirects and proxies disabled. The server checks the direct peer, bearer credential and environment on every request. Only the public application issues references. The operator cannot list accounts, send mail, confirm devices or change settings.

- **health.read** shows a current database sample of retained email jobs, live leases, expired or missing leases, oldest queue age in seconds and migration checksum agreement. Failed jobs are retained counts, not an incident rate. A successful read proves database access at that instant. Heartbeat and key-version evidence are unavailable and remain null. A failed audit or database connection withholds the entire result.
- **support.read** looks up one reference for the exact purpose. A missing, expired or mismatched reference returns the same absence. Check proof age, queue and relay separately. A finished job may have logged only. Relay acceptance never proves inbox delivery. Device proof expires after ten minutes. Support references expire after fifteen minutes. Signed pairing, client key availability and worker consent require separate evidence.

Remote peers and browser origins are rejected before reading a body. Requests have a two-second body deadline and 64-byte limit. Each local attempt and outcome uses a fresh shared correlation UUID in `operator_audit`, with time, environment, pseudonym or anonymous, purpose and outcome. A missing result means the operation may have been interrupted. Restrict access to the audit table, monitor its growth and back it up under the deployment retention policy. Application writes only append. The trigger rejects updates, deletion and truncation. Database administrators can change that protection. This local audit does not provide an independent external archive.
