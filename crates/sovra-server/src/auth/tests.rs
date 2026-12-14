use std::path::PathBuf;

use axum::{
    body::{to_bytes, Body},
    http::Request,
};
use serde::de::DeserializeOwned;
use serde_json::{json, Value};
use tower::ServiceExt;
use webauthn_authenticator_rs::{prelude::WebauthnAuthenticator, softpasskey::SoftPasskey};

use super::*;

const ORIGIN: &str = "https://sovra.test";
const RP_ID: &str = "sovra.test";

struct Client {
    _dir: tempfile::TempDir,
    metadata: PathBuf,
    auth: Auth,
    router: Router,
    authenticator: WebauthnAuthenticator<SoftPasskey>,
    login: Option<Uuid>,
}

impl Client {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let metadata = dir.path().join("metadata.db");
        let connection = Connection::open(&metadata).unwrap();
        connection
            .pragma_update(None, "application_id", 0x5356_4D44)
            .unwrap();
        connection
            .pragma_update(None, "user_version", crate::METADATA_SCHEMA_VERSION)
            .unwrap();
        connection
            .execute_batch(include_str!("../../migrations/metadata/005_passkeys.sql"))
            .unwrap();
        drop(connection);
        let auth = Auth::open(Config::new(RP_ID, ORIGIN).unwrap(), &metadata).unwrap();
        Self {
            _dir: dir,
            metadata,
            router: routes(auth.clone()),
            auth,
            authenticator: WebauthnAuthenticator::new(SoftPasskey::new(true)),
            login: None,
        }
    }

    async fn request(
        &self,
        method: &str,
        path: &str,
        content: Option<Value>,
        token: Option<Uuid>,
    ) -> (StatusCode, Value) {
        let mut request = Request::builder().method(method).uri(path);
        if content.is_some() {
            request = request.header(header::CONTENT_TYPE, "application/json");
        }
        if let Some(token) = token {
            request = request.header(header::AUTHORIZATION, format!("Bearer {token}"));
        }
        let response = self
            .router
            .clone()
            .oneshot(
                request
                    .body(content.map_or_else(Body::empty, |body| Body::from(body.to_string())))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
        let status = response.status();
        let body = to_bytes(response.into_body(), 64 * 1024).await.unwrap();
        let value = if body.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&body).unwrap()
        };
        (status, value)
    }

    async fn register(&mut self) {
        let (status, options) = self
            .request("POST", "/auth/register/start", None, None)
            .await;
        assert_eq!(status, StatusCode::OK);
        let options: Options<CreationChallengeResponse> = decoded(options);
        let handle: &[u8] = options.options.public_key.user.id.as_ref();
        let handle = handle.to_vec();
        let credential = self
            .authenticator
            .do_registration(Url::parse(ORIGIN).unwrap(), options.options)
            .unwrap();
        let (status, response) = self
            .request(
                "POST",
                "/auth/register/finish",
                Some(json!(Complete {
                    flow: options.flow,
                    credential
                })),
                None,
            )
            .await;
        assert_eq!(status, StatusCode::CREATED);
        assert_eq!(response.as_object().unwrap().len(), 1);
        let Login { login } = decoded(response);
        assert_eq!(&handle, login.as_bytes());
        self.login = Some(login);
    }

    fn reopen(&mut self) {
        self.auth = Auth::open(Config::new(RP_ID, ORIGIN).unwrap(), &self.metadata).unwrap();
        self.router = routes(self.auth.clone());
    }

    async fn prepare_assertion(&mut self, origin: &str) -> Complete<PublicKeyCredential> {
        let (status, options) = self
            .request(
                "POST",
                "/auth/login/start",
                Some(json!({ "login": self.login.unwrap() })),
                None,
            )
            .await;
        assert_eq!(status, StatusCode::OK);
        let options: Options<RequestChallengeResponse> = decoded(options);
        let credential = self
            .authenticator
            .do_authentication(Url::parse(origin).unwrap(), options.options)
            .unwrap();
        Complete {
            flow: options.flow,
            credential,
        }
    }

    async fn login(&mut self) -> Session {
        let credential = self.prepare_assertion(ORIGIN).await;
        let (status, body) = self.finish(&credential).await;
        assert_eq!(status, StatusCode::OK);
        decoded(body)
    }

    async fn finish(&self, credential: &Complete<PublicKeyCredential>) -> (StatusCode, Value) {
        self.request("POST", "/auth/login/finish", Some(json!(credential)), None)
            .await
    }
}

fn decoded<T: DeserializeOwned>(value: Value) -> T {
    serde_json::from_value(value).unwrap()
}

#[tokio::test]
async fn verified_session_maps_to_the_private_account_after_reopen() {
    let mut client = Client::new();
    client.register().await;
    client.reopen();
    let Session { token, expires_in } = client.login().await;
    assert_eq!(expires_in, SESSION_TTL.as_secs());
    let login = client.login.unwrap();
    let account: [u8; 16] = client
        .auth
        .clone()
        .run(move |service| {
            let stored = service
                .connection
                .query_row(
                    "SELECT account_id FROM passkey_account WHERE login_id = ?1",
                    [login.as_bytes()],
                    |row| row.get::<_, [u8; 16]>(0),
                )
                .unwrap();
            let actual = service.authenticate(token)?;
            assert_eq!(actual, stored);
            Ok(actual)
        })
        .await
        .unwrap();
    assert_ne!(login.as_bytes(), &account);
    assert_eq!(
        client
            .request("GET", "/auth/session", None, Some(token))
            .await,
        (StatusCode::NO_CONTENT, Value::Null)
    );
    assert_eq!(
        client
            .request("GET", "/auth/session", None, Some(Uuid::new_v4()))
            .await
            .0,
        StatusCode::UNAUTHORIZED
    );
    client.reopen();
    assert_eq!(
        client
            .request("GET", "/auth/session", None, Some(token))
            .await
            .0,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn an_assertion_for_a_different_origin_issues_no_session() {
    let mut client = Client::new();
    client.register().await;
    let assertion = client
        .prepare_assertion("https://different.sovra.test")
        .await;
    assert_eq!(
        client.finish(&assertion).await,
        (StatusCode::UNAUTHORIZED, Value::Null)
    );
}

#[test]
fn challenges_are_single_use_and_a_full_table_drops_the_oldest() {
    let mut state = Expiring::new(2, CHALLENGE_TTL);
    let now = Instant::now();
    assert_eq!(state.insert(1, 10, now), Ok(()));
    assert_eq!(state.insert(2, 20, now + Duration::from_secs(1)), Ok(()));
    assert_eq!(state.insert(2, 21, now), Err(Error::Unavailable));
    assert_eq!(state.insert(3, 30, now + Duration::from_secs(2)), Ok(()));
    assert_eq!(state.take(&1, now), None);
    assert_eq!(state.take(&2, now), Some(20));
    assert_eq!(state.take(&2, now), None);
    let expired = now + Duration::from_secs(2) + CHALLENGE_TTL;
    assert_eq!(state.get(&3, expired), None);
    assert_eq!(state.insert(4, 40, expired), Ok(()));
}

#[tokio::test]
async fn registration_waits_for_another_metadata_writer() {
    let mut client = Client::new();
    let other = Connection::open(&client.metadata).unwrap();
    other
        .query_row("PRAGMA journal_mode = WAL", [], |row| {
            row.get::<_, String>(0)
        })
        .unwrap();
    other.execute_batch("BEGIN IMMEDIATE").unwrap();
    let writer = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(500));
        other.execute_batch("COMMIT").unwrap();
    });
    client.register().await;
    writer.join().unwrap();
}

#[test]
fn auth_never_creates_or_opens_a_nonmetadata_database() {
    let dir = tempfile::tempdir().unwrap();
    let metadata = dir.path().join("metadata.db");
    let config = || Config::new(RP_ID, ORIGIN).unwrap();
    assert!(router(config(), &metadata).is_err());
    assert!(!metadata.exists());
    let connection = Connection::open(&metadata).unwrap();
    connection
        .pragma_update(None, "application_id", 0x5356_5155)
        .unwrap();
    connection
        .pragma_update(None, "user_version", crate::METADATA_SCHEMA_VERSION)
        .unwrap();
    assert!(router(config(), &metadata).is_err());
}
