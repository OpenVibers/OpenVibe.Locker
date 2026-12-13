-- phase: expand
-- Bitwarden's own apps on a Locker vault (plan §11 step 3b, 12-13). Off until the person turns "Bitwarden apps" on with
-- their vault password. The account key pair Bitwarden's apps make on first sign-in (the private key encrypted with the
-- vault key on the device, an EncString; the public key in the clear, as Bitwarden keeps it). Their sessions: random
-- access and refresh tokens, only their SHA-256 kept, dropped when the vault password changes or the switch goes off.
ALTER TABLE locker_vaults ADD COLUMN bitwarden_apps boolean NOT NULL DEFAULT false;
ALTER TABLE locker_vaults ADD COLUMN private_key text;
ALTER TABLE locker_vaults ADD COLUMN public_key text;
CREATE TABLE locker_bw_sessions (
    id uuid PRIMARY KEY,
    subject text NOT NULL REFERENCES locker_vaults(subject) ON DELETE CASCADE,
    access_hash text NOT NULL UNIQUE,
    refresh_hash text NOT NULL UNIQUE,
    client_id text NOT NULL,
    device_name text,
    device_type integer,
    access_expires timestamptz NOT NULL,
    refresh_expires timestamptz NOT NULL,
    created_at timestamptz NOT NULL,
    last_used_at timestamptz NOT NULL
);
CREATE INDEX locker_bw_sessions_subject ON locker_bw_sessions(subject);
CREATE INDEX locker_bw_sessions_refresh_expires ON locker_bw_sessions(refresh_expires);
-- The id 2026 Bitwarden clients give the vault key after sign-in (their key-id migration); kept so they stop asking.
ALTER TABLE locker_vaults ADD COLUMN user_key_id text;
