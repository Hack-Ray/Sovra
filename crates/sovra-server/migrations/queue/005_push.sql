-- Encrypted reminders stay in the unbacked queue. The wake watermark never
-- advances the acknowledgement cursor and has no effect on retention.
ALTER TABLE queue_members ADD COLUMN notified INTEGER NOT NULL DEFAULT 0;

CREATE TABLE push_subscription (
    device BLOB PRIMARY KEY,
    endpoint TEXT NOT NULL UNIQUE,
    last_wake INTEGER
) STRICT, WITHOUT ROWID;

CREATE TABLE push_reminder (
    device BLOB NOT NULL,
    due INTEGER NOT NULL,
    ciphertext BLOB NOT NULL,
    PRIMARY KEY (device, due, ciphertext)
) STRICT, WITHOUT ROWID;

PRAGMA user_version = 5;
