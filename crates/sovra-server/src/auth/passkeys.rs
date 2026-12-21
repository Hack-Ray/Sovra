//! Stored passkeys, and the routes with which a signed-in account manages
//! them. Responses name a passkey by its own random ID and never carry the
//! credential, the login handle of another account, or the internal account.

use axum::extract::{rejection::PathRejection, Path};
use rusqlite::{params, OptionalExtension, Transaction, TransactionBehavior};

use super::*;

/// A passkey being added, usable only by the session that started it.
pub(super) struct Addition {
    session: [u8; 32],
    state: PasskeyRegistration,
}

pub(super) struct Stored {
    pub owner: Owner,
    pub credential: String,
}

#[derive(Serialize)]
struct Listed {
    id: Uuid,
    /// Unix seconds; absent for passkeys registered before this was recorded.
    created_at: Option<i64>,
    /// Whether this passkey opened the session that asks.
    current: bool,
}

#[derive(Serialize)]
struct Listing {
    passkeys: Vec<Listed>,
}

fn storage<T>(result: rusqlite::Result<T>) -> Result<T, Error> {
    result.map_err(|_| Error::Unavailable)
}

fn write(connection: &mut Connection) -> Result<Transaction<'_>, Error> {
    storage(connection.transaction_with_behavior(TransactionBehavior::Immediate))
}

pub(super) fn credential_ids(connection: &Connection, login: Uuid) -> Result<Vec<Vec<u8>>, Error> {
    let mut statement = storage(connection.prepare_cached(
        "SELECT credential_id FROM passkey_account JOIN passkey_credential USING (account_id)
         WHERE login_id = ?1",
    ))?;
    let rows = storage(statement.query_map([login.as_bytes()], |row| row.get(0)))?;
    storage(rows.collect())
}

/// Both the handle and the credential must belong to the same account.
pub(super) fn find(
    connection: &Connection,
    login: Uuid,
    credential_id: &[u8],
) -> Result<Option<Stored>, Error> {
    storage(
        connection
            .query_row(
                "SELECT account_id, passkey_id, credential
                 FROM passkey_account JOIN passkey_credential USING (account_id)
                 WHERE login_id = ?1 AND credential_id = ?2",
                params![login.as_bytes(), credential_id],
                |row| {
                    Ok(Stored {
                        owner: Owner {
                            account: row.get(0)?,
                            passkey: Uuid::from_bytes(row.get(1)?),
                        },
                        credential: row.get(2)?,
                    })
                },
            )
            .optional(),
    )
}

/// `false` when the passkey changed or was removed since it was read.
pub(super) fn update(
    connection: &Connection,
    stored: &Stored,
    passkey: &Passkey,
) -> Result<bool, Error> {
    let credential = serde_json::to_string(passkey).map_err(|_| Error::Unavailable)?;
    let changed = storage(connection.execute(
        "UPDATE passkey_credential SET credential = ?1
         WHERE passkey_id = ?2 AND account_id = ?3 AND credential = ?4",
        params![
            credential,
            stored.owner.passkey.as_bytes(),
            stored.owner.account,
            stored.credential
        ],
    ))?;
    Ok(changed == 1)
}

/// `false` when the credential is already registered to some account.
pub(super) fn create_account(
    connection: &mut Connection,
    login: Uuid,
    passkey: &Passkey,
) -> Result<bool, Error> {
    let account = Uuid::new_v4().into_bytes();
    let tx = write(connection)?;
    storage(tx.execute(
        "INSERT INTO passkey_account (login_id, account_id) VALUES (?1, ?2)",
        params![login.as_bytes(), account],
    ))?;
    if !insert(&tx, account, passkey)? {
        return Ok(false);
    }
    storage(tx.commit())?;
    Ok(true)
}

fn insert(tx: &Transaction<'_>, account: [u8; 16], passkey: &Passkey) -> Result<bool, Error> {
    let credential = serde_json::to_string(passkey).map_err(|_| Error::Unavailable)?;
    let credential_id: &[u8] = passkey.cred_id().as_ref();
    let inserted = storage(tx.execute(
        "INSERT INTO passkey_credential
             (credential_id, passkey_id, account_id, credential, created_at)
         VALUES (?1, ?2, ?3, ?4, unixepoch()) ON CONFLICT (credential_id) DO NOTHING",
        params![
            credential_id,
            Uuid::new_v4().as_bytes(),
            account,
            credential
        ],
    ))?;
    Ok(inserted == 1)
}

fn count(connection: &Connection, account: [u8; 16]) -> Result<usize, Error> {
    storage(connection.query_row(
        "SELECT count(*) FROM passkey_credential WHERE account_id = ?1",
        [account],
        |row| row.get(0),
    ))
}

impl Service {
    fn passkeys(&self, token: Uuid) -> Result<Listing, Error> {
        let owner = self.authenticate(token)?;
        let mut statement = storage(self.connection.prepare_cached(
            "SELECT passkey_id, created_at FROM passkey_credential
             WHERE account_id = ?1 ORDER BY created_at, passkey_id",
        ))?;
        let rows = storage(statement.query_map([owner.account], |row| {
            let id = Uuid::from_bytes(row.get(0)?);
            Ok(Listed {
                id,
                created_at: row.get(1)?,
                current: id == owner.passkey,
            })
        }))?;
        Ok(Listing {
            passkeys: storage(rows.collect())?,
        })
    }

    fn add_start(&mut self, token: Uuid) -> Result<Options<CreationChallengeResponse>, Error> {
        let owner = self.authenticate(token)?;
        if count(&self.connection, owner.account)? >= MAX_PASSKEYS_PER_ACCOUNT {
            return Err(Error::Conflict);
        }
        let login = storage(self.connection.query_row(
            "SELECT login_id FROM passkey_account WHERE account_id = ?1",
            [owner.account],
            |row| row.get(0).map(Uuid::from_bytes),
        ))?;
        // The same user handle on every passkey is what makes them one
        // account. Excluding the known ones stops an authenticator from
        // replacing its passkey for that handle.
        let known = credential_ids(&self.connection, login)?;
        let (options, state) =
            self.start_registration(login, known.into_iter().map(Into::into).collect())?;
        let flow = Uuid::new_v4();
        let session = session_key(token);
        self.additions
            .insert(flow, Addition { session, state }, Instant::now())?;
        Ok(Options { flow, options })
    }

    /// A lost session answers 401. Every other failed ceremony answers 400,
    /// so the caller cannot tell that a credential belongs to someone else.
    fn add_finish(
        &mut self,
        token: Uuid,
        request: Complete<RegisterPublicKeyCredential>,
    ) -> Result<(), Error> {
        let owner = self.authenticate(token)?;
        let addition = self
            .additions
            .take(&request.flow, Instant::now())
            .filter(|addition| addition.session == session_key(token))
            .ok_or(Error::Invalid)?;
        let passkey = self
            .webauthn
            .finish_passkey_registration(&request.credential, &addition.state)
            .map_err(|_| Error::Invalid)?;
        let tx = write(&mut self.connection)?;
        if count(&tx, owner.account)? >= MAX_PASSKEYS_PER_ACCOUNT {
            return Err(Error::Conflict);
        }
        if !insert(&tx, owner.account, &passkey)? {
            return Err(Error::Invalid);
        }
        storage(tx.commit())
    }

    /// Ends every session the passkey opened, including the caller's own if
    /// it is the one removed. The service lock spans both steps.
    fn remove(&mut self, token: Uuid, passkey: Uuid) -> Result<(), Error> {
        let owner = self.authenticate(token)?;
        let tx = write(&mut self.connection)?;
        let removed = storage(tx.execute(
            "DELETE FROM passkey_credential WHERE passkey_id = ?1 AND account_id = ?2",
            params![passkey.as_bytes(), owner.account],
        ))?;
        if removed != 1 {
            return Err(Error::NotFound);
        }
        // Returning without a commit restores the last passkey.
        if count(&tx, owner.account)? == 0 {
            return Err(Error::Conflict);
        }
        storage(tx.commit())?;
        self.sessions.retain(|owner| owner.passkey != passkey);
        Ok(())
    }
}

pub(super) fn routes() -> Router<Auth> {
    Router::new()
        .route("/auth/passkeys", get(list))
        .route("/auth/passkeys/start", post(add_start))
        .route("/auth/passkeys/finish", post(add_finish))
        .route("/auth/passkeys/{id}", axum::routing::delete(remove))
}

async fn list(State(auth): State<Auth>, headers: HeaderMap) -> Result<Json<Listing>, Error> {
    let token = bearer(&headers)?;
    auth.run(move |service| service.passkeys(token))
        .await
        .map(Json)
}

async fn add_start(
    State(auth): State<Auth>,
    headers: HeaderMap,
) -> Result<Json<Options<CreationChallengeResponse>>, Error> {
    let token = bearer(&headers)?;
    auth.run(move |service| service.add_start(token))
        .await
        .map(Json)
}

async fn add_finish(
    State(auth): State<Auth>,
    headers: HeaderMap,
    body: Result<Json<Complete<RegisterPublicKeyCredential>>, JsonRejection>,
) -> Result<StatusCode, Error> {
    let token = bearer(&headers)?;
    let body = payload(body)?;
    auth.run(move |service| service.add_finish(token, body))
        .await
        .map(|()| StatusCode::CREATED)
}

async fn remove(
    State(auth): State<Auth>,
    headers: HeaderMap,
    id: Result<Path<Uuid>, PathRejection>,
) -> Result<StatusCode, Error> {
    let token = bearer(&headers)?;
    let Path(id) = id.map_err(|_| Error::NotFound)?;
    auth.run(move |service| service.remove(token, id))
        .await
        .map(|()| StatusCode::NO_CONTENT)
}
