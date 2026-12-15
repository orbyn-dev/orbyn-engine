-- Independent credentials. Neither digest is ever a sessions.token_digest.
CREATE TABLE oauth_codes (
    code_digest bytea PRIMARY KEY CHECK (octet_length(code_digest) = 32),
    session_id uuid NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
    client_id text NOT NULL,
    redirect_uri text NOT NULL,
    scope text NOT NULL,
    challenge bytea NOT NULL CHECK (octet_length(challenge) = 32),
    expires_at timestamptz NOT NULL
);
CREATE INDEX oauth_codes_expiry ON oauth_codes (expires_at);
CREATE INDEX oauth_codes_session ON oauth_codes (session_id);

CREATE TABLE oauth_grants (
    token_digest bytea PRIMARY KEY CHECK (octet_length(token_digest) = 32),
    session_id uuid NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
    client_id text NOT NULL,
    redirect_uri text NOT NULL,
    scope text NOT NULL,
    expires_at timestamptz NOT NULL
);
CREATE INDEX oauth_grants_expiry ON oauth_grants (expires_at);
CREATE INDEX oauth_grants_session ON oauth_grants (session_id);
