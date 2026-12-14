use std::{
    collections::{hash_map::Entry, HashMap},
    env,
    hash::Hash,
    path::Path,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use axum::{
    extract::{rejection::JsonRejection, DefaultBodyLimit, Request, State},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use rusqlite::{params, Connection, OpenFlags, OptionalExtension};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use webauthn_rs::prelude::*;

const CHALLENGE_TTL: Duration = Duration::from_secs(120);
const SESSION_TTL: Duration = Duration::from_secs(900);
const MAX_CHALLENGES: usize = 1_024;
const MAX_SESSIONS: usize = 1_024;

pub struct Config(Webauthn);

impl Config {
    pub fn from_env() -> Result<Option<Self>, &'static str> {
        match (
            env::var_os("SOVRA_WEBAUTHN_RP_ID"),
            env::var_os("SOVRA_WEBAUTHN_ORIGIN"),
        ) {
            (None, None) => Ok(None),
            (Some(id), Some(origin)) => {
                let id = id.to_str().ok_or("invalid WebAuthn RP ID")?;
                let origin = origin.to_str().ok_or("invalid WebAuthn origin")?;
                Self::new(id, origin).map(Some)
            }
            _ => Err("configure both WebAuthn settings"),
        }
    }

    pub fn new(rp_id: &str, origin: &str) -> Result<Self, &'static str> {
        let origin = Url::parse(origin).map_err(|_| "invalid WebAuthn origin")?;
        let secure = origin.scheme() == "https"
            || (origin.scheme() == "http" && origin.domain() == Some("localhost"));
        if !secure
            || !origin.username().is_empty()
            || origin.password().is_some()
            || origin.path() != "/"
            || origin.query().is_some()
            || origin.fragment().is_some()
        {
            return Err("invalid WebAuthn origin");
        }
        let webauthn = WebauthnBuilder::new(rp_id, &origin)
            .and_then(|builder| builder.rp_name("Sovra").timeout(CHALLENGE_TTL).build())
            .map_err(|_| "invalid WebAuthn RP configuration")?;
        Ok(Self(webauthn))
    }
}

#[derive(Clone)]
struct Auth(Arc<Mutex<Service>>);

pub fn router(config: Config, metadata: &Path) -> Result<Router, &'static str> {
    Auth::open(config, metadata).map(routes)
}

impl Auth {
    fn open(config: Config, metadata: &Path) -> Result<Self, &'static str> {
        let error = "open passkey metadata storage";
        let connection = Connection::open_with_flags(metadata, OpenFlags::SQLITE_OPEN_READ_WRITE)
            .map_err(|_| error)?;
        let role = connection
            .pragma_query_value(None, "application_id", |row| row.get::<_, i32>(0))
            .map_err(|_| error)?;
        let version = connection
            .pragma_query_value(None, "user_version", |row| row.get::<_, i32>(0))
            .map_err(|_| error)?;
        if role != 0x5356_4D44 || version != 5 {
            return Err(error);
        }
        connection
            .prepare("SELECT login_id, account_id, credential_id, credential FROM passkey_account")
            .map_err(|_| error)?;
        Ok(Self(Arc::new(Mutex::new(Service {
            webauthn: config.0,
            connection,
            registrations: Expiring::new(MAX_CHALLENGES, CHALLENGE_TTL),
            logins: Expiring::new(MAX_CHALLENGES, CHALLENGE_TTL),
            sessions: Expiring::new(MAX_SESSIONS, SESSION_TTL),
        }))))
    }
}

fn routes(auth: Auth) -> Router {
    Router::new()
        .route("/auth/register/start", post(register_start))
        .route("/auth/register/finish", post(register_finish))
        .route("/auth/login/start", post(login_start))
        .route("/auth/login/finish", post(login_finish))
        .route("/auth/session", get(session))
        .layer(DefaultBodyLimit::max(64 * 1024))
        .layer(middleware::from_fn(no_store))
        .with_state(auth)
}

async fn no_store(request: Request, next: Next) -> Response {
    let mut response = next.run(request).await;
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Error {
    Invalid,
    Rejected,
    Unavailable,
}

impl IntoResponse for Error {
    fn into_response(self) -> Response {
        match self {
            Self::Invalid => StatusCode::BAD_REQUEST,
            Self::Rejected => StatusCode::UNAUTHORIZED,
            Self::Unavailable => StatusCode::SERVICE_UNAVAILABLE,
        }
        .into_response()
    }
}

impl Auth {
    async fn run<T: Send + 'static>(
        self,
        f: impl FnOnce(&mut Service) -> Result<T, Error> + Send + 'static,
    ) -> Result<T, Error> {
        tokio::task::spawn_blocking(move || {
            let mut service = self.0.lock().map_err(|_| Error::Unavailable)?;
            // The WebAuthn SDK can trace parsed credential data on failures.
            tracing::subscriber::with_default(tracing::subscriber::NoSubscriber::default(), || {
                f(&mut service)
            })
        })
        .await
        .map_err(|_| Error::Unavailable)?
    }
}

struct Expiring<K, V> {
    entries: HashMap<K, (Instant, V)>,
    capacity: usize,
    ttl: Duration,
}

impl<K: Eq + Hash, V> Expiring<K, V> {
    fn new(capacity: usize, ttl: Duration) -> Self {
        Self {
            entries: HashMap::new(),
            capacity,
            ttl,
        }
    }

    fn insert(&mut self, key: K, value: V, now: Instant) -> Result<(), Error> {
        self.entries.retain(|_, (deadline, _)| *deadline > now);
        if self.entries.len() >= self.capacity {
            return Err(Error::Unavailable);
        }
        match self.entries.entry(key) {
            Entry::Vacant(entry) => {
                entry.insert((now + self.ttl, value));
                Ok(())
            }
            Entry::Occupied(_) => Err(Error::Unavailable),
        }
    }

    fn take(&mut self, key: &K, now: Instant) -> Option<V> {
        self.entries
            .remove(key)
            .filter(|(deadline, _)| *deadline > now)
            .map(|(_, value)| value)
    }

    fn get(&self, key: &K, now: Instant) -> Option<&V> {
        self.entries
            .get(key)
            .filter(|(deadline, _)| *deadline > now)
            .map(|(_, value)| value)
    }
}

struct Registration {
    login: Uuid,
    state: PasskeyRegistration,
}

struct Authentication {
    login: Uuid,
    account: [u8; 16],
    credential: String,
    state: PasskeyAuthentication,
}

struct Service {
    webauthn: Webauthn,
    connection: Connection,
    registrations: Expiring<Uuid, Registration>,
    logins: Expiring<Uuid, Authentication>,
    sessions: Expiring<[u8; 32], [u8; 16]>,
}

#[derive(Serialize, Deserialize)]
struct Options<C> {
    flow: Uuid,
    options: C,
}

#[derive(Serialize, Deserialize)]
struct Complete<C> {
    flow: Uuid,
    credential: C,
}

#[derive(Serialize, Deserialize)]
struct Login {
    login: Uuid,
}

#[derive(Serialize, Deserialize)]
struct Session {
    token: Uuid,
    expires_in: u64,
}

impl Service {
    fn register_start(&mut self) -> Result<Options<CreationChallengeResponse>, Error> {
        let login = Uuid::new_v4();
        let name = login.to_string();
        let (options, state) = self
            .webauthn
            .start_passkey_registration(login, &name, "Sovra account", None)
            .map_err(|_| Error::Unavailable)?;
        let flow = Uuid::new_v4();
        self.registrations
            .insert(flow, Registration { login, state }, Instant::now())?;
        Ok(Options { flow, options })
    }

    fn register_finish(
        &mut self,
        request: Complete<RegisterPublicKeyCredential>,
    ) -> Result<Login, Error> {
        let Some(Registration { login, state }) =
            self.registrations.take(&request.flow, Instant::now())
        else {
            return Err(Error::Rejected);
        };
        let passkey = self
            .webauthn
            .finish_passkey_registration(&request.credential, &state)
            .map_err(|_| Error::Rejected)?;
        let account = Uuid::new_v4();
        let bytes = serde_json::to_string(&passkey).map_err(|_| Error::Unavailable)?;
        let credential_id: &[u8] = passkey.cred_id().as_ref();
        let inserted = self
            .connection
            .execute(
                "INSERT INTO passkey_account (login_id, account_id, credential_id, credential)
                 VALUES (?1, ?2, ?3, ?4) ON CONFLICT DO NOTHING",
                params![login.as_bytes(), account.as_bytes(), credential_id, bytes],
            )
            .map_err(|_| Error::Unavailable)?;
        if inserted != 1 {
            return Err(Error::Rejected);
        }
        Ok(Login { login })
    }

    fn login_start(
        &mut self,
        Login { login }: Login,
    ) -> Result<Options<RequestChallengeResponse>, Error> {
        let (account, credential): ([u8; 16], String) = self
            .connection
            .query_row(
                "SELECT account_id, credential FROM passkey_account WHERE login_id = ?1",
                [login.as_bytes()],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()
            .map_err(|_| Error::Unavailable)?
            .ok_or(Error::Rejected)?;
        let passkey = serde_json::from_str(&credential).map_err(|_| Error::Unavailable)?;
        let (options, state) = self
            .webauthn
            .start_passkey_authentication(&[passkey])
            .map_err(|_| Error::Unavailable)?;
        let flow = Uuid::new_v4();
        self.logins.insert(
            flow,
            Authentication {
                login,
                account,
                credential,
                state,
            },
            Instant::now(),
        )?;
        Ok(Options { flow, options })
    }

    fn login_finish(&mut self, request: Complete<PublicKeyCredential>) -> Result<Session, Error> {
        let Some(Authentication {
            login,
            account,
            credential,
            state,
        }) = self.logins.take(&request.flow, Instant::now())
        else {
            return Err(Error::Rejected);
        };
        let result = self
            .webauthn
            .finish_passkey_authentication(&request.credential, &state)
            .map_err(|_| Error::Rejected)?;
        let mut passkey: Passkey =
            serde_json::from_str(&credential).map_err(|_| Error::Unavailable)?;
        passkey.update_credential(&result).ok_or(Error::Rejected)?;
        let updated = serde_json::to_string(&passkey).map_err(|_| Error::Unavailable)?;
        let changed = self
            .connection
            .execute(
                "UPDATE passkey_account SET credential = ?1
                 WHERE login_id = ?2 AND account_id = ?3 AND credential = ?4",
                params![updated, login.as_bytes(), account, credential],
            )
            .map_err(|_| Error::Unavailable)?;
        if changed != 1 {
            return Err(Error::Rejected);
        }
        let token = Uuid::new_v4();
        self.sessions
            .insert(session_key(token), account, Instant::now())?;
        Ok(Session {
            token,
            expires_in: SESSION_TTL.as_secs(),
        })
    }

    fn authenticate(&self, token: Uuid) -> Result<[u8; 16], Error> {
        self.sessions
            .get(&session_key(token), Instant::now())
            .copied()
            .ok_or(Error::Rejected)
    }
}

fn session_key(token: Uuid) -> [u8; 32] {
    Sha256::digest(token.as_bytes()).into()
}

fn payload<T>(json: Result<Json<T>, JsonRejection>) -> Result<T, Error> {
    json.map(|Json(body)| body).map_err(|_| Error::Invalid)
}

async fn register_start(
    State(auth): State<Auth>,
) -> Result<Json<Options<CreationChallengeResponse>>, Error> {
    auth.run(Service::register_start).await.map(Json)
}

async fn register_finish(
    State(auth): State<Auth>,
    body: Result<Json<Complete<RegisterPublicKeyCredential>>, JsonRejection>,
) -> Result<(StatusCode, Json<Login>), Error> {
    let body = payload(body)?;
    auth.run(move |service| service.register_finish(body))
        .await
        .map(|login| (StatusCode::CREATED, Json(login)))
}

async fn login_start(
    State(auth): State<Auth>,
    body: Result<Json<Login>, JsonRejection>,
) -> Result<Json<Options<RequestChallengeResponse>>, Error> {
    let body = payload(body)?;
    auth.run(move |service| service.login_start(body))
        .await
        .map(Json)
}

async fn login_finish(
    State(auth): State<Auth>,
    body: Result<Json<Complete<PublicKeyCredential>>, JsonRejection>,
) -> Result<Json<Session>, Error> {
    let body = payload(body)?;
    auth.run(move |service| service.login_finish(body))
        .await
        .map(Json)
}

async fn session(State(auth): State<Auth>, headers: HeaderMap) -> Result<StatusCode, Error> {
    let token = headers
        .get(header::AUTHORIZATION)
        .and_then(|header| header.to_str().ok())
        .and_then(|header| header.split_once(' '))
        .filter(|(scheme, _)| scheme.eq_ignore_ascii_case("bearer"))
        .and_then(|(_, token)| Uuid::parse_str(token).ok())
        .ok_or(Error::Rejected)?;
    auth.run(move |service| service.authenticate(token))
        .await
        .map(|_| StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests;
