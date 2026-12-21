-- Rows appear on first contact, or on the first activity review after an
-- upgrade, which counts as contact. The signed device log decides revocation;
-- the 'revoked' state only keeps those devices out of later reviews.
CREATE TABLE device_activity (
    device_id BLOB PRIMARY KEY REFERENCES directory_device_ids(device_id),
    state TEXT NOT NULL DEFAULT 'active'
        CHECK (state IN ('active', 'deactivated', 'revoked')),
    last_seen_at INTEGER NOT NULL CHECK (last_seen_at >= 0),
    -- The latest reminder of this absence; day 0 means none.
    reminded_day INTEGER NOT NULL DEFAULT 0 CHECK (reminded_day >= 0),
    reminded_at INTEGER NOT NULL DEFAULT 0 CHECK (reminded_at >= 0)
) STRICT, WITHOUT ROWID;

CREATE INDEX device_activity_by_contact ON device_activity(last_seen_at)
    WHERE state = 'active';

-- One row until the recipient acknowledges it. A later reminder about the
-- same device replaces an unread one.
CREATE TABLE device_reminders (
    recipient_id BLOB NOT NULL REFERENCES directory_device_ids(device_id),
    device_id BLOB NOT NULL REFERENCES directory_device_ids(device_id),
    day INTEGER NOT NULL CHECK (day > 0),
    deactivate_at INTEGER NOT NULL CHECK (deactivate_at >= 0),
    PRIMARY KEY (recipient_id, device_id)
) STRICT, WITHOUT ROWID;

CREATE INDEX device_reminders_by_device ON device_reminders(device_id);

-- Backlogs released while a persona's last active device was away. Written
-- before the queue database is touched and kept until the device acknowledges.
CREATE TABLE device_cleared_backlogs (
    device_id BLOB NOT NULL REFERENCES directory_device_ids(device_id),
    group_id BLOB NOT NULL CHECK (length(group_id) = 16),
    upto INTEGER NOT NULL CHECK (upto > 0),
    rejoin INTEGER NOT NULL CHECK (rejoin IN (0, 1)),
    released INTEGER NOT NULL DEFAULT 0 CHECK (released IN (0, 1)),
    PRIMARY KEY (device_id, group_id)
) STRICT, WITHOUT ROWID;
