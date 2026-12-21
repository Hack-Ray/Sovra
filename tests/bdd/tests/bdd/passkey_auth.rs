use std::{fmt, net::SocketAddr, path::PathBuf};

use axum::{
    body::{to_bytes, Body},
    extract::ConnectInfo,
    http::{header, Request, StatusCode},
    Router,
};
use cucumber::{given, then, when};
use serde_json::{json, Value};
use sovra_server::auth::{router_with_sessions, Config, Sessions};
use tower::ServiceExt;
use webauthn_authenticator_rs::{
    prelude::{Url, WebauthnAuthenticator},
    softpasskey::SoftPasskey,
};

mod directory;
mod passkeys;

const ORIGIN: &str = "https://sovra.test";

#[derive(cucumber::World, Default)]
pub struct PasskeyWorld {
    client: Option<Client>,
    directory: Option<directory::Fixture>,
    gateway: Option<directory::GatewayHarness>,
    passkeys: Option<passkeys::Fixture>,
}

impl fmt::Debug for PasskeyWorld {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PasskeyWorld")
            .finish_non_exhaustive()
    }
}

/// The software authenticator cannot store discoverable credentials itself.
/// This wrapper remembers what one would: its credential and user handle.
struct Authenticator {
    device: WebauthnAuthenticator<SoftPasskey>,
    credential: Value,
    user_handle: Value,
}

impl Default for Authenticator {
    fn default() -> Self {
        Self {
            device: WebauthnAuthenticator::new(SoftPasskey::new(true)),
            credential: Value::Null,
            user_handle: Value::Null,
        }
    }
}

impl Authenticator {
    fn create(&mut self, options: &Value) -> Value {
        let mut options = options.clone();
        let selection = &mut options["publicKey"]["authenticatorSelection"];
        assert_eq!(selection["residentKey"], "required");
        assert_eq!(selection["requireResidentKey"], true);
        assert_eq!(selection["userVerification"], "required");
        selection["requireResidentKey"] = json!(false);
        self.user_handle = options["publicKey"]["user"]["id"].clone();
        let created = self
            .device
            .do_registration(
                Url::parse(ORIGIN).unwrap(),
                serde_json::from_value(options).unwrap(),
            )
            .unwrap();
        self.credential = json!({ "type": "public-key", "id": created.id });
        json!(created)
    }

    fn get(&mut self, options: &Value) -> Value {
        let mut options = options.clone();
        assert_eq!(options["publicKey"]["userVerification"], "required");
        let allowed = options["publicKey"]["allowCredentials"].as_array().unwrap();
        assert!(
            allowed.is_empty() || allowed.iter().any(|c| c["id"] == self.credential["id"]),
            "this passkey is not allowed"
        );
        options["publicKey"]["allowCredentials"] = json!([self.credential]);
        let mut assertion = json!(self
            .device
            .do_authentication(
                Url::parse(ORIGIN).unwrap(),
                serde_json::from_value(options).unwrap(),
            )
            .unwrap());
        assertion["response"]["userHandle"] = self.user_handle.clone();
        assertion
    }
}

struct Client {
    _dir: tempfile::TempDir,
    metadata: PathBuf,
    router: Router,
    sessions: Sessions,
    authenticator: Authenticator,
    login: String,
    assertion: Option<Value>,
    session: Option<Value>,
    replay_status: Option<StatusCode>,
    source: SocketAddr,
    limited: Vec<(StatusCode, bool)>,
}

impl Client {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let metadata = dir.path().join("metadata.db");
        let connection = rusqlite::Connection::open(&metadata).unwrap();
        connection
            .execute_batch(concat!(
                "PRAGMA application_id = 0x53564D44;",
                include_str!(
                    "../../../../crates/sovra-server/migrations/metadata/005_passkeys.sql"
                )
            ))
            .unwrap();
        connection
            .pragma_update(None, "user_version", sovra_server::METADATA_SCHEMA_VERSION)
            .unwrap();
        for schema in [
            sovra_sequencer_sqlite::SCHEMA,
            sovra_sequencer_sqlite::REGISTRY_SCHEMA,
            sovra_directory_sqlite::SCHEMA,
            sovra_server::registry::QUEUE_REVOCATIONS_SCHEMA,
            include_str!(
                "../../../../crates/sovra-server/migrations/metadata/007_multiple_passkeys.sql"
            ),
            sovra_sequencer_sqlite::DEPARTING_SCHEMA,
            sovra_directory_sqlite::ACTIVITY_SCHEMA,
        ] {
            connection.execute_batch(schema).unwrap();
        }
        drop(connection);
        let (router, sessions) =
            router_with_sessions(Config::new("sovra.test", ORIGIN).unwrap(), &metadata).unwrap();
        Self {
            _dir: dir,
            metadata,
            router,
            sessions,
            authenticator: Authenticator::default(),
            login: String::new(),
            assertion: None,
            session: None,
            replay_status: None,
            source: SocketAddr::from(([192, 0, 2, 1], 40_000)),
            limited: Vec::new(),
        }
    }

    async fn request(
        &self,
        method: &str,
        path: &str,
        content: Option<Value>,
        token: Option<&str>,
    ) -> (StatusCode, Value) {
        let mut request = Request::builder().method(method).uri(path);
        if content.is_some() {
            request = request.header(header::CONTENT_TYPE, "application/json");
        }
        if let Some(token) = token {
            request = request.header(header::AUTHORIZATION, format!("Bearer {token}"));
        }
        let mut request = request
            .body(content.map_or_else(Body::empty, |value| Body::from(value.to_string())))
            .unwrap();
        request.extensions_mut().insert(ConnectInfo(self.source));
        let response = self.router.clone().oneshot(request).await.unwrap();
        assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
        let status = response.status();
        let body = to_bytes(response.into_body(), 64 * 1024).await.unwrap();
        let json = if body.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&body).unwrap()
        };
        (status, json)
    }

    async fn register(&mut self) {
        let (status, options) = self
            .request("POST", "/auth/register/start", None, None)
            .await;
        assert_eq!(status, StatusCode::OK);
        let credential = self.authenticator.create(&options["options"]);
        let (status, response) = self
            .request(
                "POST",
                "/auth/register/finish",
                Some(json!({ "flow": options["flow"], "credential": credential })),
                None,
            )
            .await;
        assert_eq!(status, StatusCode::CREATED);
        assert_eq!(response.as_object().unwrap().len(), 1);
        self.login = response["login"].as_str().unwrap().into();
        let stored_account: String = rusqlite::Connection::open(&self.metadata)
            .unwrap()
            .query_row(
                "SELECT lower(hex(account_id)) FROM passkey_account
                 WHERE lower(hex(login_id)) = ?1",
                [self.login.replace('-', "")],
                |row| row.get(0),
            )
            .unwrap();
        assert_ne!(self.login.replace('-', ""), stored_account);
    }

    fn reopen(&mut self) {
        (self.router, self.sessions) =
            router_with_sessions(Config::new("sovra.test", ORIGIN).unwrap(), &self.metadata)
                .unwrap();
    }

    async fn login(&mut self) {
        let (status, options) = self
            .request(
                "POST",
                "/auth/login/start",
                Some(json!({ "login": self.login })),
                None,
            )
            .await;
        assert_eq!(status, StatusCode::OK);
        let credential = self.authenticator.get(&options["options"]);
        let assertion = json!({ "flow": options["flow"], "credential": credential });
        let (status, response) = self
            .request("POST", "/auth/login/finish", Some(assertion.clone()), None)
            .await;
        assert_eq!(status, StatusCode::OK);
        self.assertion = Some(assertion);
        self.session = Some(response);
    }
}

#[given("已設定固定的 WebAuthn RP 與來源")]
fn configured(world: &mut PasskeyWorld) {
    world.client = Some(Client::new());
}

#[when("客戶端以同一個驗證器完成註冊及重啟後的登入")]
async fn register_restart_login(world: &mut PasskeyWorld) {
    let client = world.client.as_mut().unwrap();
    client.register().await;
    client.reopen();
    client.login().await;
}

#[then("工作階段只對通過驗證的帳號有效")]
async fn session_bound(world: &mut PasskeyWorld) {
    let client = world.client.as_ref().unwrap();
    let token = client.session.as_ref().unwrap()["token"].as_str().unwrap();
    assert_eq!(
        client
            .request("GET", "/auth/session", None, Some(token))
            .await,
        (StatusCode::NO_CONTENT, Value::Null)
    );
    assert_eq!(
        client
            .request("GET", "/auth/session", None, Some(&client.login))
            .await,
        (StatusCode::UNAUTHORIZED, Value::Null)
    );
}

#[then("回應只包含公開登入代號與不透明工作階段憑證")]
fn private_identity(world: &mut PasskeyWorld) {
    let response = world.client.as_ref().unwrap().session.as_ref().unwrap();
    assert_eq!(
        response
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect::<Vec<_>>(),
        ["expires_in", "token"]
    );
}

#[given("已完成 passkey 註冊及登入")]
async fn registered_and_logged_in(world: &mut PasskeyWorld) {
    configured(world);
    let client = world.client.as_mut().unwrap();
    client.register().await;
    client.login().await;
}

#[when("客戶端重送已完成的登入回應")]
async fn retry_assertion(world: &mut PasskeyWorld) {
    let client = world.client.as_mut().unwrap();
    let (status, body) = client
        .request("POST", "/auth/login/finish", client.assertion.clone(), None)
        .await;
    assert!(body.is_null());
    client.replay_status = Some(status);
}

#[then("伺服器拒絕並且不發出工作階段憑證")]
fn rejected(world: &mut PasskeyWorld) {
    assert_eq!(
        world.client.as_ref().unwrap().replay_status,
        Some(StatusCode::UNAUTHORIZED)
    );
}

#[when("同一來源持續要求註冊與登入直到超過速率限制")]
async fn flood(world: &mut PasskeyWorld) {
    let client = world.client.as_mut().unwrap();
    for (path, body) in [
        ("/auth/register/start", None),
        ("/auth/login/start", Some(json!({ "login": client.login }))),
    ] {
        let mut limited = false;
        for _ in 0..40 {
            let mut request = Request::post(path);
            if body.is_some() {
                request = request.header(header::CONTENT_TYPE, "application/json");
            }
            let mut request = request
                .body(
                    body.as_ref()
                        .map_or_else(Body::empty, |value| Body::from(value.to_string())),
                )
                .unwrap();
            request.extensions_mut().insert(ConnectInfo(client.source));
            let response = client.router.clone().oneshot(request).await.unwrap();
            if response.status() == StatusCode::TOO_MANY_REQUESTS {
                let retry = response.headers().contains_key(header::RETRY_AFTER);
                client.limited.push((response.status(), retry));
                limited = true;
                break;
            }
            assert_eq!(response.status(), StatusCode::OK);
        }
        assert!(limited, "{path} was never limited");
    }
}

#[then("超出限制的要求收到 429 與重試時間")]
fn throttled(world: &mut PasskeyWorld) {
    assert_eq!(
        world.client.as_ref().unwrap().limited,
        [(StatusCode::TOO_MANY_REQUESTS, true); 2]
    );
}

#[then("另一個來源仍可正常登入")]
async fn other_source_logs_in(world: &mut PasskeyWorld) {
    let client = world.client.as_mut().unwrap();
    client.source = SocketAddr::from(([198, 51, 100, 2], 40_000));
    client.login().await;
}
