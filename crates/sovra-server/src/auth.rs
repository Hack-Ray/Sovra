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
    http::{header, HeaderMap, HeaderName, HeaderValue, StatusCode},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use rusqlite::{Connection, OpenFlags};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use webauthn_rs::{
    fake::{FakePasskeyDistribution, WebauthnFakeCredentialGenerator},
    prelude::*,
};
use webauthn_rs_proto::{AllowCredentials, ResidentKeyRequirement};

mod directory;
mod passkeys;
mod rate_limit;

use rate_limit::{Gate, Limiter, Quota};

const CHALLENGE_TTL: Duration = Duration::from_secs(120);
const SESSION_TTL: Duration = Duration::from_secs(900);
const MAX_CHALLENGES: usize = 1_024;
const MAX_SESSIONS: usize = 1_024;
const MAX_PASSKEYS_PER_ACCOUNT: usize = 10;
const BUSY_TIMEOUT: Duration = Duration::from_secs(5);

// Each ceremony is two requests (start, finish). The global quotas keep the
// challenges issued within one CHALLENGE_TTL below MAX_CHALLENGES: a quota
// admits at most three times `requests` in two windows.
const REGISTER_PER_SOURCE: Quota = Quota {
    requests: 10,
    window: Duration::from_secs(600),
};
const REGISTER_GLOBAL: Quota = Quota {
    requests: 60,
    window: Duration::from_secs(60),
};
const LOGIN_PER_SOURCE: Quota = Quota {
    requests: 30,
    window: Duration::from_secs(60),
};
const LOGIN_GLOBAL: Quota = Quota {
    requests: 300,
    window: Duration::from_secs(60),
};
// Listing, adding and removing passkeys, all with a session.
const MANAGE_PER_SOURCE: Quota = Quota {
    requests: 30,
    window: Duration::from_secs(60),
};
const MANAGE_GLOBAL: Quota = Quota {
    requests: 300,
    window: Duration::from_secs(60),
};

pub struct Config {
    webauthn: Webauthn,
    client_ip_header: Option<HeaderName>,
}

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
                let mut config = Self::new(id, origin)?;
                if let Some(name) = env::var_os("SOVRA_CLIENT_IP_HEADER") {
                    let name = name
                        .to_str()
                        .and_then(|name| name.parse().ok())
                        .ok_or("invalid client IP header name")?;
                    config = config.with_client_ip_header(name);
                }
                Ok(Some(config))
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
        Ok(Self {
            webauthn,
            client_ip_header: None,
        })
    }

    /// Count rate limits against the address in this header instead of the
    /// TCP peer. Use only behind a proxy that overwrites it.
    pub fn with_client_ip_header(mut self, name: HeaderName) -> Self {
        self.client_ip_header = Some(name);
        self
    }
}

#[derive(Clone)]
struct Auth {
    service: Arc<Mutex<Service>>,
    client_ip_header: Option<HeaderName>,
}

pub fn router(config: Config, metadata: &Path) -> Result<Router, &'static str> {
    Auth::open(config, metadata).map(routes)
}

/// The routes plus a handle that resolves session tokens for the gateway.
pub fn router_with_sessions(
    config: Config,
    metadata: &Path,
) -> Result<(Router, Sessions), &'static str> {
    let auth = Auth::open(config, metadata)?;
    let sessions = Sessions(auth.service.clone());
    Ok((routes(auth), sessions))
}

/// Read-only view of live passkey sessions.
#[derive(Clone)]
pub struct Sessions(Arc<Mutex<Service>>);

impl Sessions {
    /// The account behind an unexpired session token.
    pub fn account(&self, token: Uuid) -> Option<[u8; 16]> {
        let service = self.0.lock().ok()?;
        service.authenticate(token).ok().map(|owner| owner.account)
    }
}

impl Auth {
    fn open(config: Config, metadata: &Path) -> Result<Self, &'static str> {
        let error = "open passkey metadata storage";
        let connection = Connection::open_with_flags(metadata, OpenFlags::SQLITE_OPEN_READ_WRITE)
            .map_err(|_| error)?;
        // The sequencer and device directory write to the same file.
        connection.busy_timeout(BUSY_TIMEOUT).map_err(|_| error)?;
        let role = connection
            .pragma_query_value(None, "application_id", |row| row.get::<_, i32>(0))
            .map_err(|_| error)?;
        let version = connection
            .pragma_query_value(None, "user_version", |row| row.get::<_, i32>(0))
            .map_err(|_| error)?;
        if role != 0x5356_4D44 || version != crate::METADATA_SCHEMA_VERSION {
            return Err(error);
        }
        connection
            .prepare("SELECT login_id, account_id FROM passkey_account")
            .map_err(|_| error)?;
        connection
            .prepare(
                "SELECT credential_id, passkey_id, account_id, credential, created_at
                 FROM passkey_credential",
            )
            .map_err(|_| error)?;
        let decoys = WebauthnFakeCredentialGenerator::<FakePasskeyDistribution>::new_hmac_key()
            .and_then(|key| WebauthnFakeCredentialGenerator::new(&key))
            .map_err(|_| "prepare passkey login")?;
        Ok(Self {
            service: Arc::new(Mutex::new(Service {
                directory: directory::Directory::open(metadata).map_err(|_| error)?,
                webauthn: config.webauthn,
                connection,
                decoys,
                registrations: Expiring::new(MAX_CHALLENGES, CHALLENGE_TTL),
                additions: Expiring::new(MAX_CHALLENGES, CHALLENGE_TTL),
                logins: Expiring::new(MAX_CHALLENGES, CHALLENGE_TTL),
                sessions: Expiring::new(MAX_SESSIONS, SESSION_TTL),
            })),
            client_ip_header: config.client_ip_header,
        })
    }
}

fn routes(auth: Auth) -> Router {
    // Registration and login have separate allowances, so a registration
    // flood does not stop existing users from signing in.
    let gate = |per_source, global| Gate {
        limiter: Arc::new(Limiter::new(per_source, global)),
        client_ip_header: auth.client_ip_header.clone(),
    };
    let register = Router::new()
        .route("/auth/register/start", post(register_start))
        .route("/auth/register/finish", post(register_finish))
        .route_layer(middleware::from_fn_with_state(
            gate(REGISTER_PER_SOURCE, REGISTER_GLOBAL),
            rate_limit::limit,
        ));
    let login = Router::new()
        .route("/auth/login/start", post(login_start))
        .route("/auth/login/finish", post(login_finish))
        .route_layer(middleware::from_fn_with_state(
            gate(LOGIN_PER_SOURCE, LOGIN_GLOBAL),
            rate_limit::limit,
        ));
    Router::new()
        .route("/auth/session", get(session).delete(logout))
        .merge(
            passkeys::routes().route_layer(middleware::from_fn_with_state(
                gate(MANAGE_PER_SOURCE, MANAGE_GLOBAL),
                rate_limit::limit,
            )),
        )
        .merge(directory::routes(auth.client_ip_header.clone()))
        .merge(register)
        .merge(login)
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
    NotFound,
    Conflict,
    Unavailable,
}

impl IntoResponse for Error {
    fn into_response(self) -> Response {
        match self {
            Self::Invalid => StatusCode::BAD_REQUEST,
            Self::Rejected => StatusCode::UNAUTHORIZED,
            Self::NotFound => StatusCode::NOT_FOUND,
            Self::Conflict => StatusCode::CONFLICT,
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
            let mut service = self.service.lock().map_err(|_| Error::Unavailable)?;
            // The WebAuthn SDK can trace parsed credential data on failures.
            tracing::subscriber::with_default(tracing::subscriber::NoSubscriber::default(), || {
                f(&mut service)
            })
        })
        .await
        .map_err(|_| Error::Unavailable)?
    }
}

/// A bounded table of short-lived values. A full table drops its oldest entry.
struct Expiring<K, V> {
    entries: HashMap<K, (Instant, V)>,
    capacity: usize,
    ttl: Duration,
}

impl<K: Clone + Eq + Hash, V> Expiring<K, V> {
    fn new(capacity: usize, ttl: Duration) -> Self {
        Self {
            entries: HashMap::new(),
            capacity,
            ttl,
        }
    }

    fn insert(&mut self, key: K, value: V, now: Instant) -> Result<(), Error> {
        self.entries.retain(|_, (deadline, _)| *deadline > now);
        if self.entries.len() >= self.capacity && !self.entries.contains_key(&key) {
            let oldest = self
                .entries
                .iter()
                .min_by_key(|(_, (deadline, _))| *deadline)
                .map(|(key, _)| key.clone());
            if let Some(oldest) = oldest {
                self.entries.remove(&oldest);
            }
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

    fn retain(&mut self, keep: impl Fn(&V) -> bool) {
        self.entries.retain(|_, (_, value)| keep(value));
    }
}

struct Registration {
    login: Uuid,
    state: PasskeyRegistration,
}

struct Authentication {
    /// The login handle the client asked for, if it gave one.
    login: Option<Uuid>,
    state: DiscoverableAuthentication,
}

/// Whose session it is and which passkey opened it.
#[derive(Clone, Copy)]
struct Owner {
    account: [u8; 16],
    passkey: Uuid,
}

struct Service {
    directory: directory::Directory,
    webauthn: Webauthn,
    connection: Connection,
    decoys: WebauthnFakeCredentialGenerator<FakePasskeyDistribution>,
    registrations: Expiring<Uuid, Registration>,
    additions: Expiring<Uuid, passkeys::Addition>,
    logins: Expiring<Uuid, Authentication>,
    sessions: Expiring<[u8; 32], Owner>,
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

#[derive(Deserialize)]
struct LoginStart {
    login: Option<Uuid>,
}

#[derive(Serialize, Deserialize)]
struct Session {
    token: Uuid,
    expires_in: u64,
}

impl Service {
    fn register_start(&mut self) -> Result<Options<CreationChallengeResponse>, Error> {
        let login = Uuid::new_v4();
        let (options, state) = self.start_registration(login, Vec::new())?;
        let flow = Uuid::new_v4();
        self.registrations
            .insert(flow, Registration { login, state }, Instant::now())?;
        Ok(Options { flow, options })
    }

    /// Asks for a discoverable passkey, so signing in needs no login handle.
    fn start_registration(
        &self,
        login: Uuid,
        exclude: Vec<CredentialID>,
    ) -> Result<(CreationChallengeResponse, PasskeyRegistration), Error> {
        let (mut options, state) = self
            .webauthn
            .start_passkey_registration(login, &login.to_string(), "Sovra account", Some(exclude))
            .map_err(|_| Error::Unavailable)?;
        let selection = options
            .public_key
            .authenticator_selection
            .get_or_insert_default();
        selection.resident_key = Some(ResidentKeyRequirement::Required);
        selection.require_resident_key = true;
        Ok((options, state))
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
        if !passkeys::create_account(&mut self.connection, login, &passkey)? {
            return Err(Error::Rejected);
        }
        Ok(Login { login })
    }

    /// Without a handle the client picks any passkey it holds. With one, the
    /// options list that account's passkeys, which also covers passkeys that
    /// were registered before discoverable ones were required.
    fn login_start(
        &mut self,
        LoginStart { login }: LoginStart,
    ) -> Result<Options<RequestChallengeResponse>, Error> {
        let (mut options, state) = self
            .webauthn
            .start_discoverable_authentication()
            .map_err(|_| Error::Unavailable)?;
        // The client decides between autofill and an explicit prompt.
        options.mediation = None;
        if let Some(login) = login {
            options.public_key.allow_credentials = self
                .allowed_credentials(login)?
                .into_iter()
                .map(|id| AllowCredentials {
                    type_: "public-key".into(),
                    id: id.into(),
                    transports: None,
                })
                .collect();
        }
        let flow = Uuid::new_v4();
        self.logins
            .insert(flow, Authentication { login, state }, Instant::now())?;
        Ok(Options { flow, options })
    }

    /// An unknown handle gets stable made-up credential IDs, so the response
    /// does not tell whether the account exists.
    fn allowed_credentials(&self, login: Uuid) -> Result<Vec<Vec<u8>>, Error> {
        let stored = passkeys::credential_ids(&self.connection, login)?;
        if !stored.is_empty() {
            return Ok(stored);
        }
        // The generator also returns empty lists, which no real account has.
        for salt in 0..=u8::MAX {
            let decoys = self
                .decoys
                .generate(&[login.as_bytes().as_slice(), &[salt]].concat())
                .map_err(|_| Error::Unavailable)?;
            if !decoys.is_empty() {
                return Ok(decoys.into_iter().map(Into::into).collect());
            }
        }
        Err(Error::Unavailable)
    }

    fn login_finish(&mut self, request: Complete<PublicKeyCredential>) -> Result<Session, Error> {
        let Some(Authentication {
            login: requested,
            state,
        }) = self.logins.take(&request.flow, Instant::now())
        else {
            return Err(Error::Rejected);
        };
        let credential = &request.credential;
        let handle = credential
            .get_user_unique_id()
            .map(Uuid::from_slice)
            .transpose()
            .map_err(|_| Error::Rejected)?;
        let login = match (requested, handle) {
            (Some(requested), Some(handle)) if requested != handle => return Err(Error::Rejected),
            (_, Some(login)) | (Some(login), None) => login,
            (None, None) => return Err(Error::Rejected),
        };
        // Read now, not at the start: a passkey removed during the ceremony no
        // longer signs in, and the counter is checked against its latest value.
        let stored = passkeys::find(&self.connection, login, credential.get_credential_id())?
            .ok_or(Error::Rejected)?;
        let mut passkey: Passkey =
            serde_json::from_str(&stored.credential).map_err(|_| Error::Unavailable)?;
        let result = self
            .webauthn
            .finish_discoverable_authentication(credential, state, &[(&passkey).into()])
            .map_err(|_| Error::Rejected)?;
        passkey.update_credential(&result).ok_or(Error::Rejected)?;
        if !passkeys::update(&self.connection, &stored, &passkey)? {
            return Err(Error::Rejected);
        }
        let token = Uuid::new_v4();
        self.sessions
            .insert(session_key(token), stored.owner, Instant::now())?;
        Ok(Session {
            token,
            expires_in: SESSION_TTL.as_secs(),
        })
    }

    fn authenticate(&self, token: Uuid) -> Result<Owner, Error> {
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
    body: Result<Json<LoginStart>, JsonRejection>,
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
    let token = bearer(&headers)?;
    auth.run(move |service| service.authenticate(token))
        .await
        .map(|_| StatusCode::NO_CONTENT)
}

async fn logout(State(auth): State<Auth>, headers: HeaderMap) -> Result<StatusCode, Error> {
    let token = bearer(&headers)?;
    auth.run(move |service| {
        service
            .sessions
            .take(&session_key(token), Instant::now())
            .ok_or(Error::Rejected)
    })
    .await
    .map(|_| StatusCode::NO_CONTENT)
}

fn bearer(headers: &HeaderMap) -> Result<Uuid, Error> {
    headers
        .get(header::AUTHORIZATION)
        .and_then(|header| header.to_str().ok())
        .and_then(|header| header.split_once(' '))
        .filter(|(scheme, _)| scheme.eq_ignore_ascii_case("bearer"))
        .and_then(|(_, token)| Uuid::parse_str(token).ok())
        .ok_or(Error::Rejected)
}

#[cfg(test)]
mod tests;
