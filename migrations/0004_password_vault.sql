-- phase: expand
-- The password vault (plan §11 step 1b, on public/js/vault-core.js: Bitwarden's key scheme). Locker keeps only what
-- cannot be read without the vault password: the KDF settings, the person's vault key wrapped by the password (an
-- EncString), a slow hash of the password hash (to confirm a password change or a removal; never the password, never
-- a key), and each item and folder name as one EncString. Sync is the whole vault at once (as Bitwarden's /sync).
CREATE TABLE locker_vaults (
    subject text PRIMARY KEY,
    salt text NOT NULL,
    kdf_iterations integer NOT NULL CHECK (kdf_iterations BETWEEN 100000 AND 2000000),
    protected_key text NOT NULL,
    auth_check text NOT NULL,
    revision bigint NOT NULL DEFAULT 1,
    created_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL
);
CREATE TABLE locker_vault_folders (
    id uuid PRIMARY KEY,
    owner text NOT NULL REFERENCES locker_vaults(subject) ON DELETE CASCADE,
    name text NOT NULL,
    revision bigint NOT NULL,
    created_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL
);
CREATE INDEX locker_vault_folders_owner ON locker_vault_folders(owner);
CREATE TABLE locker_vault_items (
    id uuid PRIMARY KEY,
    owner text NOT NULL REFERENCES locker_vaults(subject) ON DELETE CASCADE,
    type text NOT NULL,
    data text NOT NULL,
    folder uuid REFERENCES locker_vault_folders(id) ON DELETE SET NULL,
    favorite boolean NOT NULL DEFAULT false,
    revision bigint NOT NULL,
    created_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL,
    deleted_at timestamptz
);
CREATE INDEX locker_vault_items_owner ON locker_vault_items(owner);
CREATE INDEX locker_vault_items_trash ON locker_vault_items(deleted_at) WHERE deleted_at IS NOT NULL;
