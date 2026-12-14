CREATE TABLE passkey_account (
    login_id BLOB PRIMARY KEY CHECK (length(login_id) = 16),
    account_id BLOB NOT NULL UNIQUE CHECK (length(account_id) = 16),
    credential_id BLOB NOT NULL UNIQUE CHECK (length(credential_id) > 0),
    credential TEXT NOT NULL
) STRICT, WITHOUT ROWID;
