-- phase: expand
-- When a Send's last allowed download was claimed. Nobody can open it after that, so its ciphertext is erased a day
-- later (time for that last transfer to finish) instead of waiting for its expiry. Rows used up before this release
-- have none; the sweep stamps them on its first run.
ALTER TABLE locker_items ADD COLUMN spent_at timestamptz;
CREATE INDEX locker_items_spent ON locker_items(spent_at) WHERE deleted_at IS NULL AND spent_at IS NOT NULL;
