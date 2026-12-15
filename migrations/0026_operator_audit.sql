-- Append-only within the application. Restrict database ownership separately.
CREATE TABLE operator_audit (
    correlation uuid NOT NULL,
    recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    environment text NOT NULL CHECK (environment IN ('production','staging')),
    actor text NOT NULL CHECK (actor ~ '^[a-z][a-z0-9_-]{0,23}$'),
    purpose text NOT NULL CHECK (purpose IN ('health','approval_code','approval_link','invalid')),
    outcome text NOT NULL CHECK (outcome IN ('attempt','denied','invalid','unavailable','found','unknown','failed')),
    PRIMARY KEY (correlation,outcome)
);
CREATE FUNCTION reject_operator_audit_change() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'operator audit is append only';
END;
$$;
CREATE TRIGGER immutable_operator_audit BEFORE UPDATE OR DELETE OR TRUNCATE ON operator_audit
FOR EACH STATEMENT EXECUTE FUNCTION reject_operator_audit_change();
