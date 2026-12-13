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
