-- The original unversioned OPAQUE setup is generation one.
ALTER TABLE accounts ADD COLUMN setup_version integer NOT NULL DEFAULT 1 CHECK (setup_version > 0);
ALTER TABLE pending_signups ADD COLUMN setup_version integer NOT NULL DEFAULT 1 CHECK (setup_version > 0);
ALTER TABLE login_states ADD COLUMN setup_version integer NOT NULL DEFAULT 1 CHECK (setup_version > 0);
ALTER TABLE second_factor_states ADD COLUMN setup_version integer NOT NULL DEFAULT 1 CHECK (setup_version > 0);
