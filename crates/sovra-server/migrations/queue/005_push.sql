-- Encrypted reminders stay in the unbacked queue. The wake watermark never
-- advances the acknowledgement cursor and has no effect on retention.
ALTER TABLE queue_members ADD COLUMN notified INTEGER NOT NULL DEFAULT 0;

CREATE TABLE push_subscription (
    device BLOB PRIMARY KEY,
    endpoint TEXT NOT NULL UNIQUE,
    last_wake INTEGER,
    retry_at INTEGER NOT NULL DEFAULT 0,
    failures INTEGER NOT NULL DEFAULT 0
) STRICT, WITHOUT ROWID;

CREATE TABLE push_reminder (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    device BLOB NOT NULL,
    due INTEGER NOT NULL,
    ciphertext BLOB NOT NULL,
    notified INTEGER NOT NULL DEFAULT 0,
    UNIQUE (device, due, ciphertext)
) STRICT;

PRAGMA user_version = 5;
