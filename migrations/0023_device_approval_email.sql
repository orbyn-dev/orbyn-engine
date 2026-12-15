-- Short-lived, informational email challenges. A session disappearing must not
-- reset the account-wide send budget. The account row serializes send and verify.
CREATE TABLE device_approval_emails (
    id uuid PRIMARY KEY,
    account_id uuid NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    device_id uuid NOT NULL,
    session_id uuid NOT NULL,
    sent_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    digest bytea CHECK (length(digest) = 32),
    attempts integer NOT NULL DEFAULT 0 CHECK (attempts BETWEEN 0 AND 5)
);
CREATE INDEX device_approval_emails_account ON device_approval_emails(account_id, sent_at);
