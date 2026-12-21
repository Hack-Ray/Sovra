-- One account may hold several passkeys. Runs inside the migration
-- transaction: any failure leaves version 6 and every row as they were.
ALTER TABLE passkey_account RENAME TO passkey_account_v6;

CREATE TABLE passkey_account (
    login_id BLOB PRIMARY KEY CHECK (length(login_id) = 16),
    account_id BLOB NOT NULL UNIQUE CHECK (length(account_id) = 16)
) STRICT, WITHOUT ROWID;

INSERT INTO passkey_account (login_id, account_id)
SELECT login_id, account_id FROM passkey_account_v6;

-- passkey_id names a passkey in the API, so responses never carry its
-- credential ID. created_at is NULL for passkeys that predate this table.
CREATE TABLE passkey_credential (
    credential_id BLOB PRIMARY KEY CHECK (length(credential_id) > 0),
    passkey_id BLOB NOT NULL UNIQUE CHECK (length(passkey_id) = 16),
    account_id BLOB NOT NULL REFERENCES passkey_account(account_id),
    credential TEXT NOT NULL,
    created_at INTEGER
) STRICT, WITHOUT ROWID;

CREATE INDEX passkey_credential_by_account ON passkey_credential(account_id);

INSERT INTO passkey_credential (credential_id, passkey_id, account_id, credential)
SELECT credential_id, randomblob(16), account_id, credential FROM passkey_account_v6;

DROP TABLE passkey_account_v6;
