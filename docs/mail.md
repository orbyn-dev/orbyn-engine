# Send account email through Gmail SMTP

The Engine worker connects directly to `smtp.gmail.com` on port 587 and requires STARTTLS. Allow outbound TCP 587 from the worker. See the [delivery path](architecture.md#running).

## Set up the Google account

1. Choose a [Gmail or Google Workspace mailbox](https://support.google.com/a/answer/176600) and enable two-step verification.
2. Generate a dedicated [Google app password](https://support.google.com/accounts/answer/185833) for Engine. If account policy disables app passwords, ask the administrator for an approved SMTP option. The worker does not obtain OAuth tokens.
3. The SMTP login and visible sender can differ. In this example, `relay@example.com` authenticates and `Orbyn <noreply@orbyn.dev>` is the From mailbox. Use addresses you control. For Workspace, have an administrator [assign an email alias](https://support.google.com/a/answer/33327) to the login in an approved domain. Configure [Send mail as](https://support.google.com/mail/answer/22370) in that mailbox and complete any verification. An app password alone does not authorize arbitrary senders.

## Choose the Account site

Set the same environment and exact Account origin on the API and worker. Use separate settings and databases for each deployment. Omit the trailing slash.

| ORBYN_ENV | ORBYN_ACCOUNT_URL |
| --- | --- |
| staging | `https://account-staging.orbyn.dev` |
| production | `https://account.orbyn.dev` |

The API and worker reject mismatched or missing environments for the hosted Account origins. The worker checks the live sign-up record, expiry, guess limit and code before dispatch, including resends. The worker labels security mail with the configured environment. Sign-up codes last 30 minutes and device codes last 10 minutes. Codes appear in the message body only. A device link opens a review in an existing trusted browser. It cannot approve a device or transfer keys. Before handoff the worker discards stale device requests and refuses links that do not match the configured Account site. An email already handed to a relay may still arrive late. Use only the newest request. The app must recheck device enrollment after confirmation.

## Install the settings

Start with [local setup](local.md) or [staging setup](staging.md#settings). Keep the same `ORBYN_AUTH_SETUP` on the API and worker. Use `.env` for base Compose, `.env.local` for the local helper, or `.env.staging` for the hosted deployment. In the matching example file, uncomment all three mail lines together and replace both credentials and the sender in the private copy.

```dotenv
ORBYN_MAIL=
ORBYN_SMTP_URL=smtp://relay%40example.com:REPLACE_WITH_ENCODED_APP_PASSWORD@smtp.gmail.com:587?tls=required
ORBYN_MAIL_FROM=Orbyn <noreply@orbyn.dev>
```

- Leave `ORBYN_MAIL=` explicitly empty. Omitting it in local or staging Compose selects `log-codes`, which conflicts with SMTP.
- Use the full login email as the username. For example, `relay@example.com` becomes `relay%40example.com`. Keep the literal `@` before the server hostname.
- Replace `REPLACE_WITH_ENCODED_APP_PASSWORD` with the app password, removing any spaces Google displays between groups. Never use the normal account password. Percent-encode the two credentials separately, once. For example, `:` becomes `%3A`, `/` becomes `%2F` and `%` becomes `%25`. Leave the URL separators intact.
- The visible From address can differ from the login when Gmail recognizes it as a verified alias. Keep the sender email unencoded in `ORBYN_MAIL_FROM`.
- The worker upgrades the port 587 connection with STARTTLS before authenticating. Leave `?tls=required` in place. No separate SMTP host, port, username, password or Maddy variables are needed.

Treat the whole URL as a secret. Never paste it into chat, a command line, tickets or logs. Avoid printing rendered Compose configuration. Only the worker receives the URL in Compose. For a native installation, supply the same settings in the worker process environment.

Run `scripts/local.sh up` locally. For staging or production, install Python 3.9+ on the deployment host, run `scripts/deploy-staging.sh --check` and follow the [deployment guide](deployment.md). Recreate the worker after changing settings. Restarting the existing container retains its old environment.

## Change only the sender

After authorizing the alias, privately back up the existing environment file and change only `ORBYN_MAIL_FROM`. Leave the SMTP URL, authentication setup and database credentials unchanged. Validate Compose with `config --quiet` and recreate only the worker using the existing project and environment file. Send an authorized test message and inspect the received From header. If Gmail rewrites the sender or rejects delivery, check the exact mailbox’s alias assignment, verification and Workspace policy. Restore the previous approved From and recreate the worker if needed.

## Test and troubleshoot

Offline checks use synthetic data. The Rust tests exercise a loopback relay, including certificate verification, STARTTLS stripping and encoded SMTP credentials. The Compose check renders both stacks without starting services.

```sh
cargo test -p orbyn-core -p orbyn-cli -p orbyn-worker
python3 scripts/test_mail_compose.py
```

For a live acceptance check, use an authorized test inbox and one invite. Verify that the worker stays up without a log-codes warning, the message arrives with the expected sender, the code completes signup, and the recipient’s authentication results show the expected domain alignment. The API health endpoint alone cannot confirm mail delivery. Do not copy a code or address into a support report.

If Gmail authentication fails, check the login, app password, allowed sender and SMTP authentication policy. For TLS failures check outbound port 587, DNS, system time and the certificate chain. Keep `?tls=required`. The worker retries transient failures and stops retrying permanent refusals or expired jobs.

## Migrate or roll back

Keep the current relay settings in the deployment secret store. Update the three settings together and recreate the services. Pending jobs use the new worker, so check the queue before switching test data to live delivery. Confirm delivery before retiring previous credentials or DNS authorizations. To roll back, restore the previous working TLS relay and recreate the services. Existing implicit TLS relays using `smtps://` still work. Only for private invite-only testing, remove all three settings to restore the local or staging log default.
