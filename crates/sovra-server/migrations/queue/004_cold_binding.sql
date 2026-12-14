CREATE TABLE queue_cold_binding (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    scope TEXT NOT NULL,
    namespace BLOB NOT NULL DEFAULT (randomblob(16)) CHECK (length(namespace) = 16)
) STRICT;

CREATE INDEX queue_message_ids_by_seq ON queue_message_ids(group_id, seq);

PRAGMA user_version = 4;
