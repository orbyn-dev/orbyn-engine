-- Allow 'compute' as a signed device app label alongside 'planner' and 'engineering'.
ALTER TABLE devices DROP CONSTRAINT IF EXISTS devices_app_check;
ALTER TABLE devices ADD CONSTRAINT devices_app_check CHECK (app IN ('planner', 'engineering', 'compute'));

ALTER TABLE pending_signups DROP CONSTRAINT IF EXISTS pending_signups_device_app_check;
ALTER TABLE pending_signups ADD CONSTRAINT pending_signups_device_app_check CHECK (device_app IN ('planner', 'engineering', 'compute'));
