CREATE TABLE IF NOT EXISTS queue_heads (
    group_id BLOB NOT NULL PRIMARY KEY,
    head INTEGER NOT NULL CHECK (head >= 0)
) STRICT, WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS queue_members (
    group_id BLOB NOT NULL,
    device_id BLOB NOT NULL,
    cursor INTEGER NOT NULL CHECK (cursor >= 0),
    PRIMARY KEY (group_id, device_id)
) STRICT, WITHOUT ROWID;

CREATE INDEX IF NOT EXISTS queue_members_by_device ON queue_members(device_id);

CREATE TABLE IF NOT EXISTS queue_deactivated (
    device_id BLOB NOT NULL PRIMARY KEY
) STRICT, WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS queue_message_ids (
    group_id BLOB NOT NULL,
    message_id BLOB NOT NULL,
    sender BLOB NOT NULL,
    seq INTEGER NOT NULL CHECK (seq > 0),
    PRIMARY KEY (group_id, message_id)
) STRICT, WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS queue_application (
    group_id BLOB NOT NULL,
    seq INTEGER NOT NULL CHECK (seq > 0),
    message_id BLOB NOT NULL,
    sender BLOB NOT NULL,
    epoch BLOB NOT NULL,
    ciphertext BLOB NOT NULL,
    PRIMARY KEY (group_id, seq)
) STRICT, WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS queue_handshake (
    group_id BLOB NOT NULL,
    seq INTEGER NOT NULL CHECK (seq > 0),
    message_id BLOB NOT NULL,
    sender BLOB NOT NULL,
    epoch BLOB NOT NULL,
    ciphertext BLOB NOT NULL,
    PRIMARY KEY (group_id, seq)
) STRICT, WITHOUT ROWID;

CREATE INDEX IF NOT EXISTS queue_handshake_by_epoch ON queue_handshake(group_id, epoch);

ALTER TABLE queue_message_ids ADD COLUMN kind INTEGER;
ALTER TABLE queue_message_ids ADD COLUMN epoch BLOB;
ALTER TABLE queue_message_ids ADD COLUMN completed_at INTEGER;

UPDATE queue_message_ids AS id
SET (kind, epoch) = (
    SELECT 0, entry.epoch FROM queue_application entry
    WHERE entry.group_id = id.group_id AND entry.seq = id.seq
    UNION ALL
    SELECT 1, entry.epoch FROM queue_handshake entry
    WHERE entry.group_id = id.group_id AND entry.seq = id.seq
)
WHERE kind IS NULL;

UPDATE queue_message_ids
SET completed_at = unixepoch()
WHERE kind IS NULL;

CREATE INDEX queue_message_ids_expiry ON queue_message_ids(completed_at)
    WHERE completed_at IS NOT NULL;

CREATE TABLE queue_overflow (
    group_id BLOB NOT NULL,
    device_id BLOB NOT NULL,
    seq INTEGER NOT NULL CHECK (seq > 0),
    PRIMARY KEY (group_id, device_id, seq)
) STRICT, WITHOUT ROWID;
CREATE INDEX queue_overflow_by_entry ON queue_overflow(group_id, seq);

PRAGMA user_version = 2;
