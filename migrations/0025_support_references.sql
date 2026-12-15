-- One optional short-lived receipt per queued device request. Never a credential.
CREATE TABLE device_support_references (
    digest bytea PRIMARY KEY CHECK (octet_length(digest)=32),
    request_id uuid UNIQUE NOT NULL REFERENCES device_approval_emails(id) ON DELETE CASCADE,
    environment text NOT NULL CHECK (environment IN ('staging','production')),
    purpose text NOT NULL CHECK (purpose IN ('approval_code','approval_link')),
    expires_at timestamptz NOT NULL,
    consumed_at timestamptz,
    handoff text CHECK (handoff IN ('relay_accepted','log_only')),
    handoff_at timestamptz
);
CREATE INDEX device_support_expiry ON device_support_references (expires_at);
