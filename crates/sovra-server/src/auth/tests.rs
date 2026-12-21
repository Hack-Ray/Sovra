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
            .execute_batch(concat!(
                include_str!("../../migrations/metadata/005_passkeys.sql"),
                include_str!("../../migrations/metadata/007_multiple_passkeys.sql"),
            ))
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
        let credential = self.create(options.options);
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

    /// The software authenticator refuses resident keys, although every key it
    /// makes stays available to the test like one.
    fn create(&mut self, mut options: CreationChallengeResponse) -> RegisterPublicKeyCredential {
        let selection = options.public_key.authenticator_selection.as_mut().unwrap();
        assert_eq!(
            selection.resident_key,
            Some(ResidentKeyRequirement::Required)
        );
        assert!(std::mem::take(&mut selection.require_resident_key));
        self.authenticator
            .do_registration(Url::parse(ORIGIN).unwrap(), options)
            .unwrap()
    }

    async fn start_adding(&self, token: Uuid) -> Options<CreationChallengeResponse> {
        let (status, options) = self
            .request("POST", "/auth/passkeys/start", None, Some(token))
            .await;
        assert_eq!(status, StatusCode::OK);
        decoded(options)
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

async fn submit(
    client: &Client,
    path: &str,
    flow: Uuid,
    credential: &RegisterPublicKeyCredential,
    token: Option<Uuid>,
) -> StatusCode {
    let body = json!({ "flow": flow, "credential": credential });
    client.request("POST", path, Some(body), token).await.0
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
            let actual = service.authenticate(token)?.account;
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

#[tokio::test]
async fn an_account_from_before_the_upgrade_signs_in_with_and_without_its_handle() {
    let mut client = Client::new();
    client.register().await;
    let connection = Connection::open(&client.metadata).unwrap();
    connection
        .execute_batch(concat!(
            "ALTER TABLE passkey_account RENAME TO upgraded;",
            include_str!("../../migrations/metadata/005_passkeys.sql"),
            "INSERT INTO passkey_account
                 SELECT login_id, account_id, credential_id, credential
                 FROM upgraded JOIN passkey_credential USING (account_id);
             DROP TABLE passkey_credential;
             DROP TABLE upgraded;",
            include_str!("../../migrations/metadata/007_multiple_passkeys.sql"),
        ))
        .unwrap();
    client.reopen();
    let Session { token, .. } = client.login().await;

    let (_, listing) = client
        .request("GET", "/auth/passkeys", None, Some(token))
        .await;
    assert_eq!(listing["passkeys"][0]["created_at"], Value::Null);
    assert_eq!(listing["passkeys"][0]["current"], true);

    let (_, known) = client
        .request(
            "POST",
            "/auth/login/start",
            Some(json!({ "login": client.login })),
            None,
        )
        .await;
    let known: Options<RequestChallengeResponse> = decoded(known);
    let (_, start) = client
        .request("POST", "/auth/login/start", Some(json!({})), None)
        .await;
    let mut start: Options<RequestChallengeResponse> = decoded(start);
    start.options.public_key.allow_credentials = known.options.public_key.allow_credentials;
    let mut credential = client
        .authenticator
        .do_authentication(Url::parse(ORIGIN).unwrap(), start.options)
        .unwrap();
    credential.response.user_handle = Some(client.login.unwrap().as_bytes().to_vec().into());
    let answer = Complete {
        flow: start.flow,
        credential,
    };
    assert_eq!(client.finish(&answer).await.0, StatusCode::OK);
}

#[tokio::test]
async fn an_assertion_without_user_verification_issues_no_session() {
    let mut client = Client::new();
    client.register().await;
    let (_, start) = client
        .request(
            "POST",
            "/auth/login/start",
            Some(json!({ "login": client.login })),
            None,
        )
        .await;
    let mut start: Options<RequestChallengeResponse> = decoded(start);
    let policy = &mut start.options.public_key.user_verification;
    *policy = serde_json::from_value(json!("discouraged")).unwrap();
    let credential = client
        .authenticator
        .do_authentication(Url::parse(ORIGIN).unwrap(), start.options)
        .unwrap();
    let answer = Complete {
        flow: start.flow,
        credential,
    };
    assert_eq!(client.finish(&answer).await.0, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn overlapping_logins_check_the_counter_against_its_latest_value() {
    let mut client = Client::new();
    client.register().await;
    let first = client.prepare_assertion(ORIGIN).await;
    let second = client.prepare_assertion(ORIGIN).await;
    let third = client.prepare_assertion(ORIGIN).await;
    assert_eq!(client.finish(&first).await.0, StatusCode::OK);
    assert_eq!(client.finish(&third).await.0, StatusCode::OK);
    assert_eq!(client.finish(&second).await.0, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn registration_and_addition_challenges_are_not_interchangeable() {
    let mut client = Client::new();
    client.register().await;
    let Session { token, .. } = client.login().await;

    let addition = client.start_adding(token).await;
    let excluded = addition.options.public_key.exclude_credentials.as_ref();
    assert_eq!(excluded.unwrap().len(), 1);
    let user: &[u8] = addition.options.public_key.user.id.as_ref();
    assert_eq!(user, client.login.unwrap().as_bytes());
    let credential = client.create(addition.options);
    let status = submit(
        &client,
        "/auth/register/finish",
        addition.flow,
        &credential,
        None,
    );
    assert_eq!(status.await, StatusCode::UNAUTHORIZED);

    let (_, start) = client
        .request("POST", "/auth/register/start", None, None)
        .await;
    let start: Options<CreationChallengeResponse> = decoded(start);
    let credential = client.create(start.options);
    let status = submit(
        &client,
        "/auth/passkeys/finish",
        start.flow,
        &credential,
        Some(token),
    );
    assert_eq!(status.await, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn a_credential_belongs_to_one_account_only() {
    let mut client = Client::new();
    client.register().await;
    let Session { token, .. } = client.login().await;
    let addition = client.start_adding(token).await;
    let credential = client.create(addition.options);
    // Another account already holds the credential ID.
    let id = credential.raw_id.to_vec();
    Connection::open(&client.metadata)
        .unwrap()
        .execute_batch(&format!(
            "INSERT INTO passkey_account VALUES (zeroblob(16), zeroblob(16));
             INSERT INTO passkey_credential
             VALUES (X'{}', zeroblob(16), zeroblob(16), '{{}}', 0);",
            id.iter().map(|b| format!("{b:02x}")).collect::<String>()
        ))
        .unwrap();
    let status = submit(
        &client,
        "/auth/passkeys/finish",
        addition.flow,
        &credential,
        Some(token),
    );
    assert_eq!(status.await, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn managing_passkeys_is_rate_limited_apart_from_login() {
    let mut client = Client::new();
    client.register().await;
    let mut limited = 0;
    for _ in 0..=MANAGE_PER_SOURCE.requests {
        let (status, _) = client.request("GET", "/auth/passkeys", None, None).await;
        if status == StatusCode::TOO_MANY_REQUESTS {
            limited += 1;
        } else {
            assert_eq!(status, StatusCode::UNAUTHORIZED);
        }
    }
    assert_eq!(limited, 1);
    client.login().await;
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
