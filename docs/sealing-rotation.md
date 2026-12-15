# Rotate the keys for stored secrets

The optional `sealing` object inside the JSON form of `ORBYN_AUTH_SETUP` controls queued mail, TOTP secrets and device push tokens. Password setup versions and sealing versions have independent lifetimes. Keep the existing support key unchanged.

## First cutover

1. Test in staging using its own credentials. Back up the database and matching private configuration together, rehearse a restore and arrange a maintenance window. Stop every API and worker process before changing the configuration.
2. Generate 32 independent random bytes in the deployment secret manager. Encode them as base64url without padding. If generating locally, run the following in a private terminal in an empty protected directory and import the resulting file into the secret manager. Never copy the key to chat or logs.

   ```sh
   python3 -c 'import base64,os,secrets; f=os.open("sealing-key",os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600); os.write(f,base64.urlsafe_b64encode(secrets.token_bytes(32)).rstrip(b"=")); os.close(f)'
   ```

3. Add this object to the existing setup JSON. Replace the placeholder privately. Enable legacy reads only if the deployment has pre-rotation ciphertext. Without a sealing object, the original setup-derived format remains in use.

   ```json
   {"sealing":{"active":1,"keys":{"1":"REPLACE_PRIVATELY"},"legacy":true}}
   ```

4. Install the same complete configuration on all replicas and workers before restarting them. Verify a previously enrolled TOTP account, an authorized email test and push registration. Check new writes and old reads before resuming traffic.

## Rotate and retire

For each rotation, repeat the coordinated cutover. Add a fresh key under a new positive integer version, retain earlier keys for reads and set `active` to the new version. Never reuse a key or version. A new write authenticates the version, purpose and original row binding. It starts with ASCII `orbyn/seal/v1`, one zero byte and the four-byte big-endian version. Legacy values have no header.

Rotation does not rewrite old rows. Before removing any version or disabling legacy reads, inventory `account_totp.secret`, `push_tokens.sealed_token` and the base64url-decoded `sealed` field of queued mail payloads by header. Report counts only. Drain old mail, refresh push registrations and arrange safe TOTP re-enrollment for accounts that still depend on an old key. Keep reads enabled until the affected count is zero. Losing a key can prevent TOTP sign-in, drop queued mail or invalidate push registrations.

Keep the matching keys with protected backup sets for as long as restores require them. For rollback after new writes, retain all read keys and switch the active writer back to a known good version. Older binaries cannot read the new ciphertext. Restoring an earlier binary requires restoring its matching database and secrets together.
