CREATE TABLE groups (
    id BLOB PRIMARY KEY CHECK (length(id) = 16),
    epoch INTEGER NOT NULL CHECK (epoch >= 0)
) STRICT, WITHOUT ROWID;

CREATE TABLE group_leaves (
    group_id BLOB NOT NULL REFERENCES groups(id),
    device_id BLOB NOT NULL CHECK (length(device_id) = 16),
    executor INTEGER NOT NULL CHECK (executor IN (0, 1)),
    PRIMARY KEY (group_id, device_id)
) STRICT, WITHOUT ROWID;
