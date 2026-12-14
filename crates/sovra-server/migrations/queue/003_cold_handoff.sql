ALTER TABLE queue_members ADD COLUMN hot_count INTEGER NOT NULL DEFAULT 0 CHECK (hot_count >= 0);

UPDATE queue_members AS member
SET hot_count = (
    SELECT count(*) FROM queue_application AS entry
    WHERE entry.group_id = member.group_id
      AND entry.seq > member.cursor
      AND entry.sender != member.device_id
      AND NOT EXISTS (
          SELECT 1 FROM queue_overflow AS deferred
          WHERE deferred.group_id = entry.group_id
            AND deferred.device_id = member.device_id
            AND deferred.seq = entry.seq
      )
);

ALTER TABLE queue_application RENAME TO queue_application_v2;
CREATE TABLE queue_application (
    group_id BLOB NOT NULL,
    seq INTEGER NOT NULL CHECK (seq > 0),
    message_id BLOB NOT NULL,
    sender BLOB NOT NULL,
    epoch BLOB NOT NULL,
    ciphertext BLOB,
    PRIMARY KEY (group_id, seq)
) STRICT, WITHOUT ROWID;
INSERT INTO queue_application SELECT * FROM queue_application_v2;
DROP TABLE queue_application_v2;

CREATE TABLE queue_cold (
    group_id BLOB NOT NULL,
    seq INTEGER NOT NULL CHECK (seq > 0),
    state TEXT NOT NULL CHECK (state IN ('pending', 'uploading', 'confirmed', 'retired')),
    PRIMARY KEY (group_id, seq)
) STRICT, WITHOUT ROWID;

INSERT INTO queue_cold
SELECT DISTINCT group_id, seq, 'pending' FROM queue_overflow;

CREATE INDEX queue_cold_work ON queue_cold(group_id, seq) WHERE state != 'confirmed';

CREATE TABLE queue_dedup_clock (
    singleton INTEGER NOT NULL PRIMARY KEY CHECK (singleton = 1),
    logical_now INTEGER NOT NULL CHECK (logical_now >= 0)
) STRICT;

-- Wall timestamps may already be skewed. Give legacy completions a fresh window.
UPDATE queue_message_ids SET completed_at = 0 WHERE completed_at IS NOT NULL;
INSERT INTO queue_dedup_clock VALUES (1, 0);

PRAGMA user_version = 3;
