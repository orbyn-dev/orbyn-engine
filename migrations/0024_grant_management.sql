-- Management IDs are independent of the secret used for authentication.
-- Existing grants receive fresh IDs and older issuers can omit the new column.
ALTER TABLE oauth_grants ADD COLUMN id uuid NOT NULL DEFAULT gen_random_uuid() UNIQUE;
