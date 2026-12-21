//! Discoverable sign-in and several passkeys per account.

use std::{
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    thread,
    time::Instant,
};

use sovra_protocol::{DeviceId, GroupId};
use sovra_sequencer::{Leaf, LeafKind, MembershipChange, MembershipLimits, Sequencer};
use sovra_sequencer_sqlite::{provision_registered_leaf, SqliteSequencer};
use uuid::Uuid;

use super::*;

const LIMIT: usize = 10;

#[derive(Default)]
pub struct Fixture {
    second: Authenticator,
    second_token: String,
    responses: Vec<(StatusCode, Value)>,
    pending: Vec<(&'static str, Value)>,
    commits: usize,
    unavailable: usize,
}

impl Client {
    async fn post(&self, path: &str, content: Value, token: Option<&str>) -> (StatusCode, Value) {
        self.request("POST", path, Some(content), token).await
    }

    fn session_token(&self) -> String {
        self.session.as_ref().unwrap()["token"]
            .as_str()
            .unwrap()
            .into()
    }

    /// A signed login answer without a login handle, not yet submitted.
    async fn assertion(&self, with: &mut Authenticator) -> Value {
        let (status, start) = self.post("/auth/login/start", json!({}), None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(start["options"]["publicKey"]["allowCredentials"], json!([]));
        json!({ "flow": start["flow"], "credential": with.get(&start["options"]) })
    }

    async fn sign_in(&self, with: &mut Authenticator) -> (StatusCode, Value) {
        let assertion = self.assertion(with).await;
        self.post("/auth/login/finish", assertion, None).await
    }

    async fn sign_in_token(&self, with: &mut Authenticator) -> String {
        let (status, session) = self.sign_in(with).await;
        assert_eq!(status, StatusCode::OK);
        session["token"].as_str().unwrap().into()
    }

    async fn addition(&self, token: &str, with: &mut Authenticator) -> Value {
        let (status, start) = self
            .request("POST", "/auth/passkeys/start", None, Some(token))
            .await;
        assert_eq!(status, StatusCode::OK);
        json!({ "flow": start["flow"], "credential": with.create(&start["options"]) })
    }

    async fn add(&self, token: &str, with: &mut Authenticator) -> (StatusCode, Value) {
        let addition = self.addition(token, with).await;
        self.post("/auth/passkeys/finish", addition, Some(token))
            .await
    }

    async fn list(&self, token: &str) -> Vec<Value> {
        let (status, body) = self
            .request("GET", "/auth/passkeys", None, Some(token))
            .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body.as_object().unwrap().len(), 1);
        body["passkeys"].as_array().unwrap().clone()
    }

    async fn remove(&self, token: &str, id: &str) -> (StatusCode, Value) {
        self.request("DELETE", &format!("/auth/passkeys/{id}"), None, Some(token))
            .await
    }

    fn account(&self, token: &str) -> Option<[u8; 16]> {
        self.sessions.account(token.parse::<Uuid>().unwrap())
    }

    /// Rate limits are per source and have their own scenario.
    fn change_source(&mut self) {
        let SocketAddr::V4(source) = self.source else {
            unreachable!()
        };
        let next = std::net::Ipv4Addr::from(u32::from(*source.ip()) + 1);
        self.source = SocketAddr::from((next, 40_000));
    }
}

fn denied(status: StatusCode) -> (StatusCode, Value) {
    (status, Value::Null)
}

#[when("客戶端在新裝置以同步的 passkey 登入且不提供登入代號")]
async fn new_device(world: &mut PasskeyWorld) {
    let client = world.client.as_mut().unwrap();
    let mut synced = std::mem::take(&mut client.authenticator);
    let second_token = client.sign_in_token(&mut synced).await;
    client.authenticator = synced;
    world.passkeys = Some(Fixture {
        second_token,
        ..Fixture::default()
    });
}

#[then("工作階段屬於原本的帳號")]
fn same_account(world: &mut PasskeyWorld) {
    let client = world.client.as_ref().unwrap();
    let account = client.account(&client.session_token());
    assert!(account.is_some());
    let fixture = world.passkeys.as_ref().unwrap();
    assert_eq!(client.account(&fixture.second_token), account);
}

#[when("客戶端以自己的 passkey 回報另一個帳號的使用者代號，或不回報使用者代號")]
async fn mismatched_handle(world: &mut PasskeyWorld) {
    let client = world.client.as_mut().unwrap();
    let victim_login = client.login.clone();
    let victim = std::mem::take(&mut client.authenticator);
    client.register().await;
    let mut own = std::mem::take(&mut client.authenticator);
    let own_handle = own.user_handle.clone();
    let mut responses = Vec::new();
    for handle in [
        victim.user_handle.clone(),
        json!("AAAAAAAAAAAAAAAAAAAAAA"),
        json!("AA"),
        Value::Null,
    ] {
        own.user_handle = handle;
        responses.push(client.sign_in(&mut own).await);
    }
    // Asking for the victim's handle does not help either.
    let (_, start) = client
        .post("/auth/login/start", json!({ "login": victim_login }), None)
        .await;
    own.user_handle = own_handle;
    let mut options = start["options"].clone();
    options["publicKey"]["allowCredentials"] = json!([]);
    let answer = json!({ "flow": start["flow"], "credential": own.get(&options) });
    responses.push(client.post("/auth/login/finish", answer, None).await);
    assert_eq!(client.sign_in(&mut own).await.0, StatusCode::OK);
    world.passkeys = Some(Fixture {
        responses,
        ..Fixture::default()
    });
}

#[then("伺服器一律以相同的 401 拒絕且不發出工作階段憑證")]
fn uniform_rejection(world: &mut PasskeyWorld) {
    assert_eq!(
        world.passkeys.as_ref().unwrap().responses,
        vec![denied(StatusCode::UNAUTHORIZED); 5]
    );
}

#[when("客戶端分別以既有與不存在的登入代號開始登入")]
async fn probe_handles(world: &mut PasskeyWorld) {
    let client = world.client.as_ref().unwrap();
    let unknown = Uuid::from_u128(7);
    let mut responses = Vec::new();
    for login in [json!(client.login), json!(unknown), json!(unknown)] {
        responses.push(
            client
                .post("/auth/login/start", json!({ "login": login }), None)
                .await,
        );
    }
    world.passkeys = Some(Fixture {
        responses,
        ..Fixture::default()
    });
}

fn shape(value: &Value) -> Value {
    match value {
        Value::Object(fields) => fields
            .iter()
            .map(|(name, value)| (name.clone(), shape(value)))
            .collect(),
        Value::Array(items) => json!([shape(&items[0])]),
        Value::String(_) => json!("string"),
        other => other.clone(),
    }
}

#[then("兩者的狀態與欄位相同，且不存在的代號無法完成登入")]
async fn indistinguishable(world: &mut PasskeyWorld) {
    let client = world.client.as_mut().unwrap();
    let responses = &world.passkeys.as_ref().unwrap().responses;
    let [(known_status, known), (status, unknown), (_, again)] = &responses[..] else {
        panic!("three probes")
    };
    assert_eq!((*known_status, *status), (StatusCode::OK, StatusCode::OK));
    assert_eq!(shape(known), shape(unknown));
    let allowed = |response: &Value| response["options"]["publicKey"]["allowCredentials"].clone();
    assert_eq!(allowed(unknown), allowed(again));
    assert_ne!(allowed(unknown), allowed(known));

    let mut options = unknown["options"].clone();
    options["publicKey"]["allowCredentials"] = json!([]);
    let answer = json!({
        "flow": unknown["flow"], "credential": client.authenticator.get(&options)
    });
    assert_eq!(
        client.post("/auth/login/finish", answer, None).await,
        denied(StatusCode::UNAUTHORIZED)
    );
}

#[when("使用者在已登入的工作階段新增第二把 passkey")]
async fn add_second(world: &mut PasskeyWorld) {
    let client = world.client.as_ref().unwrap();
    let mut fixture = Fixture::default();
    assert_eq!(
        client
            .request("POST", "/auth/passkeys/start", None, None)
            .await,
        denied(StatusCode::UNAUTHORIZED)
    );
    assert_eq!(
        client
            .add(&client.session_token(), &mut fixture.second)
            .await,
        denied(StatusCode::CREATED)
    );
    world.passkeys = Some(fixture);
}

#[then("兩把 passkey 都能登入同一個帳號")]
async fn both_sign_in(world: &mut PasskeyWorld) {
    let client = world.client.as_mut().unwrap();
    let fixture = world.passkeys.as_mut().unwrap();
    let account = client.account(&client.session_token());
    client.reopen();
    let mut first = std::mem::take(&mut client.authenticator);
    let first_token = client.sign_in_token(&mut first).await;
    client.authenticator = first;
    fixture.second_token = client.sign_in_token(&mut fixture.second).await;
    assert!(account.is_some());
    assert_eq!(client.account(&first_token), account);
    assert_eq!(client.account(&fixture.second_token), account);
    // The handle kept by an existing browser still works.
    client.login().await;
    assert_eq!(client.account(&client.session_token()), account);
}

#[then("清單列出兩把 passkey 且不含憑證內容或帳號對應")]
async fn listed(world: &mut PasskeyWorld) {
    let client = world.client.as_ref().unwrap();
    let fixture = world.passkeys.as_ref().unwrap();
    let passkeys = client.list(&fixture.second_token).await;
    assert_eq!(passkeys.len(), 2);
    for passkey in &passkeys {
        let fields: Vec<_> = passkey.as_object().unwrap().keys().collect();
        assert_eq!(fields, ["created_at", "current", "id"]);
        assert!(passkey["created_at"].as_i64().unwrap() > 0);
    }
    assert_eq!(passkeys.iter().filter(|p| p["current"] == true).count(), 1);
    let account = Uuid::from_bytes(client.account(&fixture.second_token).unwrap());
    let text = json!(passkeys).to_string();
    for secret in [
        &account.to_string(),
        &client.login,
        client.authenticator.credential["id"].as_str().unwrap(),
        fixture.second.credential["id"].as_str().unwrap(),
    ] {
        assert!(!text.contains(secret));
    }
}

#[when("新增 passkey 途中改由其他工作階段完成，或原工作階段已登出")]
async fn other_session_finishes(world: &mut PasskeyWorld) {
    let client = world.client.as_mut().unwrap();
    let first = client.session_token();
    client.login().await;
    let second = client.session_token();
    let mut fixture = Fixture::default();

    let addition = client.addition(&first, &mut fixture.second).await;
    let other = client
        .post("/auth/passkeys/finish", addition.clone(), Some(&second))
        .await;
    // The attempt used up the challenge, for the original session too.
    let replay = client
        .post("/auth/passkeys/finish", addition, Some(&first))
        .await;

    let addition = client.addition(&first, &mut fixture.second).await;
    let (status, _) = client
        .request("DELETE", "/auth/session", None, Some(&first))
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let logged_out = client
        .post("/auth/passkeys/finish", addition, Some(&first))
        .await;
    fixture.responses = vec![other, replay, logged_out];
    world.passkeys = Some(fixture);
}

#[then("伺服器拒絕新增且帳號仍只有一把 passkey")]
async fn addition_rejected(world: &mut PasskeyWorld) {
    let client = world.client.as_ref().unwrap();
    let fixture = world.passkeys.as_mut().unwrap();
    assert_eq!(
        fixture.responses,
        [
            denied(StatusCode::BAD_REQUEST),
            denied(StatusCode::BAD_REQUEST),
            denied(StatusCode::UNAUTHORIZED),
        ]
    );
    assert_eq!(client.list(&client.session_token()).await.len(), 1);
    assert_eq!(
        client.sign_in(&mut fixture.second).await,
        denied(StatusCode::UNAUTHORIZED)
    );
}

#[given("使用者已新增第二把 passkey 並以它登入")]
async fn second_signed_in(world: &mut PasskeyWorld) {
    add_second(world).await;
    let client = world.client.as_ref().unwrap();
    let fixture = world.passkeys.as_mut().unwrap();
    fixture.second_token = client.sign_in_token(&mut fixture.second).await;
}

#[when("使用者在第二把 passkey 的登入與新增途中移除它")]
async fn remove_mid_ceremony(world: &mut PasskeyWorld) {
    let client = world.client.as_ref().unwrap();
    let fixture = world.passkeys.as_mut().unwrap();
    let login = client.assertion(&mut fixture.second).await;
    let addition = client
        .addition(&fixture.second_token, &mut Authenticator::default())
        .await;
    fixture.pending = vec![
        ("/auth/login/finish", login),
        ("/auth/passkeys/finish", addition),
    ];
    let first = client.session_token();
    let passkeys = client.list(&first).await;
    let second = passkeys.iter().find(|p| p["current"] == false).unwrap();
    assert_eq!(
        client.remove(&first, second["id"].as_str().unwrap()).await,
        denied(StatusCode::NO_CONTENT)
    );
}

#[then("進行中的登入、新增與它開啟的工作階段都失效")]
async fn everything_revoked(world: &mut PasskeyWorld) {
    let client = world.client.as_ref().unwrap();
    let fixture = world.passkeys.as_mut().unwrap();
    for (path, body) in fixture.pending.drain(..) {
        assert_eq!(
            client.post(path, body, Some(&fixture.second_token)).await,
            denied(StatusCode::UNAUTHORIZED)
        );
    }
    assert_eq!(
        client
            .request("GET", "/auth/session", None, Some(&fixture.second_token))
            .await,
        denied(StatusCode::UNAUTHORIZED)
    );
    assert_eq!(
        client.sign_in(&mut fixture.second).await,
        denied(StatusCode::UNAUTHORIZED)
    );
}

#[then("第一把 passkey 仍可登入")]
async fn first_remains(world: &mut PasskeyWorld) {
    let client = world.client.as_mut().unwrap();
    assert!(client.account(&client.session_token()).is_some());
    client.login().await;
    assert_eq!(client.list(&client.session_token()).await.len(), 1);
}

#[when("使用者嘗試移除唯一的 passkey")]
async fn remove_last(world: &mut PasskeyWorld) {
    let client = world.client.as_ref().unwrap();
    let token = client.session_token();
    let passkeys = client.list(&token).await;
    let id = passkeys[0]["id"].as_str().unwrap();
    world.passkeys = Some(Fixture {
        responses: vec![client.remove(&token, id).await],
        ..Fixture::default()
    });
}

#[then("伺服器拒絕移除且該 passkey 仍可登入")]
async fn last_kept(world: &mut PasskeyWorld) {
    assert_eq!(
        world.passkeys.as_ref().unwrap().responses,
        [denied(StatusCode::CONFLICT)]
    );
    first_remains(world).await;
}

#[when("另一個帳號嘗試移除這把 passkey")]
async fn remove_foreign(world: &mut PasskeyWorld) {
    let client = world.client.as_mut().unwrap();
    let owner = client.session_token();
    let target = client.list(&owner).await[0]["id"].clone();
    let (login, authenticator) = (
        client.login.clone(),
        std::mem::take(&mut client.authenticator),
    );
    client.register().await;
    client.login().await;
    let other = client.session_token();
    let responses = vec![
        client.remove(&other, target.as_str().unwrap()).await,
        client.remove(&other, &Uuid::from_u128(7).to_string()).await,
        client.remove(&other, "not-an-id").await,
    ];
    client.login = login;
    client.authenticator = authenticator;
    world.passkeys = Some(Fixture {
        responses,
        ..Fixture::default()
    });
}

#[then("回應與 passkey 不存在時相同且該 passkey 仍可登入")]
async fn foreign_kept(world: &mut PasskeyWorld) {
    assert_eq!(
        world.passkeys.as_ref().unwrap().responses,
        vec![denied(StatusCode::NOT_FOUND); 3]
    );
    let client = world.client.as_mut().unwrap();
    client.login().await;
    assert_eq!(client.list(&client.session_token()).await.len(), 1);
}

#[when("使用者持續新增 passkey 直到上限")]
async fn fill(world: &mut PasskeyWorld) {
    let client = world.client.as_mut().unwrap();
    let token = client.session_token();
    // Started below the limit, finished after it was reached.
    let late = client.addition(&token, &mut Authenticator::default()).await;
    for _ in 1..LIMIT {
        client.change_source();
        assert_eq!(
            client.add(&token, &mut Authenticator::default()).await,
            denied(StatusCode::CREATED)
        );
    }
    let responses = vec![
        client
            .post("/auth/passkeys/finish", late, Some(&token))
            .await,
        client
            .request("POST", "/auth/passkeys/start", None, Some(&token))
            .await,
    ];
    world.passkeys = Some(Fixture {
        responses,
        ..Fixture::default()
    });
}

#[then("伺服器拒絕超出上限的新增且既有的 passkey 不變")]
async fn limit_holds(world: &mut PasskeyWorld) {
    assert_eq!(
        world.passkeys.as_ref().unwrap().responses,
        vec![denied(StatusCode::CONFLICT); 2]
    );
    let client = world.client.as_mut().unwrap();
    client.login().await;
    assert_eq!(client.list(&client.session_token()).await.len(), LIMIT);
}

#[when("sequencer 持續寫入群組與 epoch 時客戶端反覆註冊、登入、新增與移除 passkey")]
async fn write_together(world: &mut PasskeyWorld) {
    let client = world.client.as_mut().unwrap();
    let setup = rusqlite::Connection::open(&client.metadata).unwrap();
    setup.execute_batch(sovra_sequencer_sqlite::SCHEMA).unwrap();
    let mode: String = setup
        .query_row("PRAGMA journal_mode = WAL", [], |row| row.get(0))
        .unwrap();
    assert_eq!(mode, "wal");
    provision_registered_leaf(
        &setup,
        Leaf {
            device: DeviceId(1),
            kind: LeafKind::Member,
        },
    )
    .unwrap();

    let connection = rusqlite::Connection::open(&client.metadata).unwrap();
    let mut sequencer = SqliteSequencer::new(connection, MembershipLimits::default()).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let stopped = stop.clone();
    let writer = thread::spawn(move || {
        let (group, device) = (GroupId(1), DeviceId(1));
        sequencer.create_group(group, device, &[device]).unwrap();
        let mut commits = 0;
        while !stopped.load(Ordering::Relaxed) {
            let started = Instant::now();
            let change = MembershipChange {
                add: &[],
                remove: &[],
            };
            let seen = sequencer.epoch(group).unwrap();
            sequencer
                .accept_commit(group, seen, device, change)
                .unwrap();
            commits += 1;
            // SQLite's lock is not fair. Resting as long as the write took
            // keeps it contended without shutting everyone else out.
            thread::sleep(started.elapsed());
        }
        commits
    });

    let mut statuses = Vec::new();
    for _ in 0..12 {
        client.change_source();
        let mut first = Authenticator::default();
        let (status, start) = client
            .request("POST", "/auth/register/start", None, None)
            .await;
        statuses.push(status);
        let answer = json!({
            "flow": start["flow"], "credential": first.create(&start["options"])
        });
        statuses.push(client.post("/auth/register/finish", answer, None).await.0);
        let (status, session) = client.sign_in(&mut first).await;
        statuses.push(status);
        let token = session["token"].as_str().unwrap_or_default().to_owned();
        let mut second = Authenticator::default();
        statuses.push(client.add(&token, &mut second).await.0);
        let passkeys = client.list(&token).await;
        let added = passkeys.iter().find(|p| p["current"] == false).unwrap();
        statuses.push(client.remove(&token, added["id"].as_str().unwrap()).await.0);
    }
    stop.store(true, Ordering::Relaxed);
    let commits = writer.join().expect("sequencer write failed");
    assert_eq!(statuses.len(), 60);
    world.passkeys = Some(Fixture {
        commits,
        unavailable: statuses.iter().filter(|s| !s.is_success()).count(),
        ..Fixture::default()
    });
}

#[then("所有驗證要求與 sequencer 寫入都成功")]
fn all_written(world: &mut PasskeyWorld) {
    let fixture = world.passkeys.as_ref().unwrap();
    assert_eq!(fixture.unavailable, 0);
    assert!(fixture.commits > 12, "only {} commits", fixture.commits);
}
