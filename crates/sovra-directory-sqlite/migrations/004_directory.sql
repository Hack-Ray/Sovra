CREATE TABLE directory_personas (
    persona_id BLOB PRIMARY KEY CHECK (length(persona_id) = 16),
    account_id BLOB NOT NULL CHECK (length(account_id) = 16)
) STRICT, WITHOUT ROWID;

CREATE TABLE directory_device_ids (
    device_id BLOB PRIMARY KEY CHECK (length(device_id) = 16),
    persona_id BLOB NOT NULL REFERENCES directory_personas(persona_id)
) STRICT, WITHOUT ROWID;

CREATE INDEX directory_device_ids_by_persona ON directory_device_ids(persona_id);

CREATE TABLE directory_events (
    persona_id BLOB NOT NULL REFERENCES directory_personas(persona_id),
    log_seq BLOB NOT NULL CHECK (length(log_seq) = 8),
    event BLOB NOT NULL,
    PRIMARY KEY (persona_id, log_seq)
) STRICT, WITHOUT ROWID;

CREATE TABLE directory_packages (
    device_id BLOB NOT NULL REFERENCES directory_device_ids(device_id),
    package_id BLOB NOT NULL CHECK (length(package_id) = 16),
    fallback INTEGER NOT NULL CHECK (fallback IN (0, 1)),
    payload BLOB,
    signature BLOB,
    CHECK (
        (payload IS NULL AND signature IS NULL)
        OR (payload IS NOT NULL AND signature IS NOT NULL AND length(signature) = 64)
    ),
    PRIMARY KEY (device_id, package_id)
) STRICT, WITHOUT ROWID;

CREATE UNIQUE INDEX directory_active_fallback
    ON directory_packages(device_id) WHERE fallback = 1 AND payload IS NOT NULL;

CREATE INDEX directory_available_packages
    ON directory_packages(device_id, package_id) WHERE payload IS NOT NULL;
