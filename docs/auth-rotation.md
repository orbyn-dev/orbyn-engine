# Rotate the OPAQUE password setup

This procedure is opt-in. An unchanged `ORBYN_AUTH_SETUP` remains generation one. Replacing that value with another single setup would strand all existing accounts. Password records can move only when a client knows the password. New sign-ins on already trusted, upgraded devices migrate automatically. A new device must first complete approval and then sign in again with the same keys.

## Prepare

1. Rehearse on staging with its own keys. Back up the database and its exact configuration together to protected storage. Test a restore before changing production.
2. Install migration `0022_auth_rotation.sql` and matching API, worker and client builds while still on generation one. Update every signup client to echo the optional `setup_version` from registration start at finish. Earlier clients can still sign in while their generation is retained but cannot create accounts after activation. Clients without the rotation exchange cannot move a password. Provide access to a supported trusted device before announcing a cutoff. Do not rely on browser, Planner or Notes builds without checking their specific support.
3. With the original single setup supplied privately through the environment, capture the output of `orbyn auth-support-key` in your secret manager. Keep that support key stable for authentication state, throttling, recovery codes, tombstones and legacy ciphertext. Independently capture a new `orbyn auth-setup` output for generation two. Neither command writes the database. Both print secrets. Redirect output directly to protected storage and never include it in chat, logs or command arguments.

## Open the window

Stop all API and worker replicas for the change. Configure the same single-line JSON secret as `ORBYN_AUTH_SETUP` everywhere, replacing the placeholders privately. Preserve any existing sealing configuration. For new independent sealing keys, follow [sealing rotation](sealing-rotation.md).

```json
{"active":2,"support":"SUPPORT_KEY","setups":{"1":"ORIGINAL_SETUP","2":"NEW_SETUP"}}
```

Restart together. Verify new signup, a trusted reauthentication, an existing second factor and queued mail. A registration begun under another setup must restart. Previously completed registrations awaiting email verification keep their original version. Avoid mixed deployments. Assign a new increasing integer and fresh key for every future generation. Never move a number to another key.

Check progress without displaying account details.

```sql
SELECT setup_version, count(*) FROM accounts GROUP BY setup_version;
SELECT setup_version, count(*) FROM pending_signups WHERE expires_at > now() GROUP BY setup_version;
```

## Cutoff and recovery

Keep old setups until affected users have migrated or the operator has explicitly accepted loss of password access for remaining accounts. At cutoff repeat the maintenance window and remove the retired entry from `setups`. Keep the active entry, support key and sealing configuration. Old records and in-flight password challenges for that generation fail. Existing sessions are unaffected. Revoke sessions separately during incident response.

For rollback, restore the last working key ring **including any generation already written**. Never revert to a single setup after generation two starts writing. A database restore also needs the keys from the matching backup. Rotation cannot protect copies already taken or repair a compromised support key. If an attacker had the old setup and password database, treat affected passwords as exposed and plan credential resets.
