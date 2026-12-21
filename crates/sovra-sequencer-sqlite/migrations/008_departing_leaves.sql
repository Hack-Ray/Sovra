CREATE INDEX group_leaves_by_device ON group_leaves(device_id);

-- Leaves of deactivated devices. They have left the server roster but stay in
-- the MLS tree until a member's Remove commit.
CREATE TABLE group_departing_leaves (
    group_id BLOB NOT NULL REFERENCES groups(id),
    device_id BLOB NOT NULL CHECK (length(device_id) = 16),
    executor INTEGER NOT NULL CHECK (executor IN (0, 1)),
    PRIMARY KEY (group_id, device_id)
) STRICT, WITHOUT ROWID;
