CREATE TABLE queue_revocations (
    device_id BLOB PRIMARY KEY CHECK (length(device_id) = 16),
    attempts INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0)
) STRICT, WITHOUT ROWID;

CREATE INDEX queue_revocations_retry_order ON queue_revocations(attempts, device_id);
