CREATE TABLE sequencer_registered_leaves (
    device_id BLOB PRIMARY KEY CHECK (length(device_id) = 16),
    executor INTEGER NOT NULL CHECK (executor IN (0, 1))
) STRICT, WITHOUT ROWID;
