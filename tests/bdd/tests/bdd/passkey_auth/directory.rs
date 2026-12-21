use super::*;
use ed25519_dalek::{Signer, SigningKey};
use openmls::prelude::Lifetime;
use sovra_directory::{
    Approval, Device, DeviceEvent, Enrollment, FallbackRotation, KeyPackage, PackageKind,
    PersonaId, Revocation, VerifiedDeviceLog,
};
use sovra_protocol::DeviceId;
use uuid::Uuid;

pub(super) struct Fixture {
    persona: PersonaId,
    log: VerifiedDeviceLog,
    fallback: Option<KeyPackage>,
    regular: Option<KeyPackage>,
}

fn key(n: u8) -> SigningKey {
    SigningKey::from_bytes(&[n; 32])
}

fn device(n: u8) -> Device {
    Device {
        id: DeviceId(u128::MAX - u128::from(n)),
        signing_key: key(n).verifying_key().to_bytes(),
    }
}

fn id(value: u128) -> Uuid {
    Uuid::from_u128(value)
}

impl Client {
    fn token(&self) -> &str {
        self.session.as_ref().unwrap()["token"].as_str().unwrap()
    }

    async fn directory(&self, path: &str, body: Value, expected: StatusCode) -> Value {
        let (status, result) = self
            .request(
                "POST",
                &format!("/directory/{path}"),
                Some(body),
                Some(self.token()),
            )
            .await;
        assert_eq!(status, expected, "{path}");
        assert!(!result.to_string().contains("account"));
        if status != StatusCode::OK {
            assert!(result.is_null());
        }
        result
    }
}

impl Fixture {
    async fn new(client: &Client) -> Self {
        let prepare = client.directory("prepare", json!({}), StatusCode::OK).await;
        let persona = PersonaId(
            serde_json::from_value::<Uuid>(prepare["persona"].clone())
                .unwrap()
                .as_u128(),
        );
        assert_eq!(prepare, json!({"persona":id(persona.0)}));
        let mut f = Self {
            persona,
            fallback: None,
            regular: None,
            log: VerifiedDeviceLog::new(persona, device(1)),
        };
        let (first, req) = f.registration(1, 1);
        client
            .directory("register", req, StatusCode::NO_CONTENT)
            .await;
        f.log.update(&[DeviceEvent::Enrolled(first)]).unwrap();
        f.check_history(client).await;
        f
    }

    fn registration(&self, n: u8, log_seq: u64) -> (Enrollment, Value) {
        let device = device(n);
        let possession_sig = key(n)
            .sign(&device.possession_message(self.persona, log_seq))
            .to_bytes();
        (
            Enrollment {
                device,
                approval: None,
                possession_sig,
                log_seq,
            },
            json!({"persona":id(self.persona.0),"device":id(device.id.0),"signing_key":device.signing_key,"possession":&possession_sig[..]}),
        )
    }

    async fn check_history(&self, client: &Client) {
        let result = client
            .directory("log", json!({"persona":id(self.persona.0)}), StatusCode::OK)
            .await;
        let expected: Vec<_> = self.log.events().iter().map(|event| match event {
            DeviceEvent::Enrolled(e) | DeviceEvent::EnrolledV2(e) => json!({
                "event":"enrolled","version": if e.approval.is_some(){2}else{1},
                "device":id(e.device.id.0),"signing_key":e.device.signing_key,
                "possession":&e.possession_sig[..],"log_seq":e.log_seq,
                "approver":e.approval.map(|a|id(a.approver_device_id.0)),
                "approval":e.approval.as_ref().map(|a|&a.approval_sig[..])
            }),
            DeviceEvent::RevokedV2(e) => json!({"event":"revoked","version":2,
                "device":id(e.device.0),"revoker":id(e.revoker.0),"log_seq":e.log_seq,"signature":&e.signature[..]}),
            DeviceEvent::FallbackRotated(e) => json!({
                "event":"rotated","version":1,"device":id(e.device.0),"log_seq":e.log_seq,
                "old_id":id(e.old_id),"new_id":id(e.new_id),
                "content_hash":e.new_package_hash,"signature":&e.signature[..]
            }),
            _=>panic!("unexpected fixture event"),
        }).collect();
        assert_eq!(result, Value::Array(expected));
    }

    async fn approve(&mut self, client: &Client, expected: StatusCode) {
        let position = self.log.next_log_position().unwrap();
        let (mut record, registration) = self.registration(2, position.seq);
        let approver = device(1).id;
        let approval_sig = key(1)
            .sign(
                &record
                    .device
                    .approval_message_v2(self.persona, position, approver),
            )
            .to_bytes();
        let req = json!({"registration":registration,"approver":id(approver.0),"approval":&approval_sig[..],"log_seq":position.seq});
        client.directory("enroll", req, expected).await;
        record.approval = Some(Approval {
            approver_device_id: approver,
            approval_sig,
        });
        let mut events = self.log.events().to_vec();
        events.push(DeviceEvent::EnrolledV2(record));
        assert_eq!(
            self.log.update(&events).is_ok(),
            expected == StatusCode::NO_CONTENT
        );
    }
}

#[when("角色的最後一台裝置簽署撤銷後嘗試加入新裝置")]
async fn revoke_and_retry(world: &mut PasskeyWorld) {
    let client = world.client.as_mut().unwrap();
    let mut f = Fixture::new(client).await;
    let position = f.log.next_log_position().unwrap();
    let root = device(1).id;
    let mut rev = Revocation {
        device: root,
        revoker: root,
        signature: [0; 64],
        log_seq: position.seq,
    };
    rev.signature = key(1)
        .sign(&rev.signing_message_v2(f.persona, position.previous_hash))
        .to_bytes();
    let request = json!({
        "persona":id(f.persona.0), "device":id(root.0), "revoker":id(root.0),
        "signature":&rev.signature[..], "log_seq":position.seq,
    });
    client
        .directory("revoke", request, StatusCode::NO_CONTENT)
        .await;
    f.log
        .update(&[f.log.events()[0], DeviceEvent::RevokedV2(rev)])
        .unwrap();
    client.login().await;
    client
        .directory("register", f.registration(2, 1).1, StatusCode::FORBIDDEN)
        .await;
    f.approve(client, StatusCode::FORBIDDEN).await;
    world.directory = Some(f);
}

#[then("目錄拒絕重新初始化與已撤銷裝置的核准且紀錄不變")]
async fn still_revoked(world: &mut PasskeyWorld) {
    let f = world.directory.as_ref().unwrap();
    assert!(f.log.active_device(device(1).id).is_none());
    f.check_history(world.client.as_ref().unwrap()).await;
}

#[when("客戶端透過目錄端點提交同角色有效裝置簽署的核准")]
async fn approve(world: &mut PasskeyWorld) {
    let client = world.client.as_ref().unwrap();
    let mut f = Fixture::new(client).await;
    f.approve(client, StatusCode::NO_CONTENT).await;
    world.directory = Some(f);
}

#[then("公開紀錄可驗證新裝置且回應不含帳號對應")]
async fn public_evidence(world: &mut PasskeyWorld) {
    let f = world.directory.as_ref().unwrap();
    assert_eq!(f.log.active_device(device(2).id), Some(device(2)));
    f.check_history(world.client.as_ref().unwrap()).await;
}

#[when("已登錄裝置的使用者登出再以原 passkey 登入")]
async fn logout(world: &mut PasskeyWorld) {
    let client = world.client.as_mut().unwrap();
    world.directory = Some(Fixture::new(client).await);
    let token = client.token().to_owned();
    assert_eq!(
        client
            .request("DELETE", "/auth/session", None, Some(&token))
            .await
            .0,
        StatusCode::NO_CONTENT
    );
    client.login().await;
    client.replay_status = Some(
        client
            .request("POST", "/directory/prepare", Some(json!({})), Some(&token))
            .await
            .0,
    );
}

#[then("舊工作階段已失效且原裝置仍在")]
async fn retained(world: &mut PasskeyWorld) {
    let client = world.client.as_ref().unwrap();
    assert_eq!(client.replay_status, Some(StatusCode::UNAUTHORIZED));
    world
        .directory
        .as_ref()
        .unwrap()
        .check_history(client)
        .await;
}

#[when("已登入的客戶端連續查詢裝置目錄直到超過限制")]
async fn directory_flood(world: &mut PasskeyWorld) {
    let client = world.client.as_mut().unwrap();
    for _ in 0..80 {
        let mut request = Request::post("/directory/log")
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::AUTHORIZATION, format!("Bearer {}", client.token()))
            .body(Body::from(json!({"persona":id(0)}).to_string()))
            .unwrap();
        request.extensions_mut().insert(ConnectInfo(client.source));
        let response = client.router.clone().oneshot(request).await.unwrap();
        if response.status() == StatusCode::TOO_MANY_REQUESTS {
            client.limited.push((
                response.status(),
                response.headers().contains_key(header::RETRY_AFTER),
            ));
            break;
        }
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }
}

#[then("目錄回應限流和重試時間")]
fn directory_limit(world: &mut PasskeyWorld) {
    assert_eq!(
        world.client.as_ref().unwrap().limited,
        [(StatusCode::TOO_MANY_REQUESTS, true)]
    );
}

impl Fixture {
    fn package(&self, leaf_key: u8, identity: u8, package_id: u128, fallback: bool) -> KeyPackage {
        self.package_with_lifetime(
            leaf_key,
            identity,
            package_id,
            fallback,
            Lifetime::default(),
        )
    }

    fn package_with_lifetime(
        &self,
        leaf_key: u8,
        identity: u8,
        package_id: u128,
        fallback: bool,
        lifetime: Lifetime,
    ) -> KeyPackage {
        use openmls::prelude::{
            tls_codec::Serialize as _, BasicCredential, Ciphersuite, CredentialWithKey,
        };
        use openmls_basic_credential::SignatureKeyPair;
        use openmls_rust_crypto::OpenMlsRustCrypto;

        let suite = Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519;
        let signer = SignatureKeyPair::from_raw(
            suite.signature_algorithm(),
            key(leaf_key).to_bytes().to_vec(),
            device(leaf_key).signing_key.to_vec(),
        );
        let credential = CredentialWithKey {
            credential: BasicCredential::new(device(identity).id.0.to_be_bytes().to_vec()).into(),
            signature_key: signer.to_public_vec().into(),
        };
        let mut builder = openmls::prelude::KeyPackage::builder().key_package_lifetime(lifetime);
        if fallback {
            use openmls::prelude::{Capabilities, ExtensionType};
            builder = builder
                .mark_as_last_resort()
                .leaf_node_capabilities(Capabilities::new(
                    None,
                    None,
                    Some(&[ExtensionType::LastResort]),
                    None,
                    None,
                ));
        }
        let bundle = builder
            .build(suite, &OpenMlsRustCrypto::default(), &signer, credential)
            .unwrap();
        let mut package = KeyPackage {
            id: package_id,
            kind: if fallback {
                PackageKind::LastResort
            } else {
                PackageKind::OneTime
            },
            bytes: bundle.key_package().tls_serialize_detached().unwrap(),
            signature: [0; 64],
        };
        package.signature = key(1)
            .sign(&package.signing_message(self.persona, device(1).id))
            .to_bytes();
        package
    }

    fn upload(&self, package: &KeyPackage) -> Value {
        json!({"persona":id(self.persona.0),"device":id(device(1).id.0),
            "id":id(package.id),"last_resort":package.kind==PackageKind::LastResort,
            "bytes":package.bytes,"signature":&package.signature[..]})
    }

    async fn take(&self, client: &Client, expected: Option<&KeyPackage>) {
        let req = json!({"requester":id(self.persona.0),"persona":id(self.persona.0),"device":id(device(1).id.0)});
        let Some(pkg) = expected else {
            client.directory("take", req, StatusCode::NO_CONTENT).await;
            return;
        };
        let result = client.directory("take", req, StatusCode::OK).await;
        assert_eq!(
            result,
            json!({
                "id":id(pkg.id),"last_resort":pkg.kind==PackageKind::LastResort,
                "bytes":pkg.bytes,"signature":&pkg.signature[..]
            })
        );
        sovra_directory_mls::verify_package(&self.log, device(1).id, pkg).unwrap();
    }
}

#[when("已核准裝置為不同 leaf 公鑰或身分的 MLS 套件簽署外層簽章")]
async fn invalid_mls(world: &mut PasskeyWorld) {
    let client = world.client.as_ref().unwrap();
    let f = Fixture::new(client).await;
    for package in [f.package(2, 1, 1, false), f.package(1, 2, 1, false)] {
        f.log.verify_key_package(device(1).id, &package).unwrap();
        assert!(sovra_directory_mls::verify_package(&f.log, device(1).id, &package).is_err());
        client
            .directory("upload", f.upload(&package), StatusCode::FORBIDDEN)
            .await;
    }
    world.directory = Some(f);
}

#[then("目錄與收件端都拒絕錯配且正確套件只能取用一次")]
async fn valid_mls(world: &mut PasskeyWorld) {
    let client = world.client.as_ref().unwrap();
    let f = world.directory.as_ref().unwrap();
    f.take(client, None).await;
    let package = f.package(1, 1, 1, false);
    client
        .directory("upload", f.upload(&package), StatusCode::NO_CONTENT)
        .await;
    let mut spoof = f.upload(&package);
    spoof["account_id"] = json!(id(777));
    client
        .directory("upload", spoof, StatusCode::BAD_REQUEST)
        .await;
    f.take(client, Some(&package)).await;
    f.take(client, None).await;
    client
        .directory("upload", f.upload(&package), StatusCode::FORBIDDEN)
        .await;
}

impl Fixture {
    async fn rotate(
        &self,
        client: &Client,
        replacement: &KeyPackage,
        status: StatusCode,
    ) -> FallbackRotation {
        let position = self.log.next_log_position().unwrap();
        let mut record = FallbackRotation {
            device: device(1).id,
            log_seq: position.seq,
            old_id: self.fallback.as_ref().unwrap().id,
            new_id: replacement.id,
            new_package_hash: replacement.content_hash(),
            signature: [0; 64],
        };
        record.signature = key(1)
            .sign(&record.signing_message(self.persona, position.previous_hash))
            .to_bytes();
        let request = json!({
            "upload":self.upload(replacement), "log_seq":position.seq,
            "old_id":id(record.old_id), "signature":&record.signature[..]
        });
        client.directory("rotate", request, status).await;
        record
    }
}

#[when("已核准裝置嘗試以不同 leaf 金鑰輪替保留套件")]
async fn invalid_rotation(world: &mut PasskeyWorld) {
    let client = world.client.as_ref().unwrap();
    let mut f = Fixture::new(client).await;
    let original = f.package(1, 1, 7, true);
    client
        .directory("upload", f.upload(&original), StatusCode::NO_CONTENT)
        .await;
    f.fallback = Some(original);
    f.rotate(client, &f.package(2, 1, 8, true), StatusCode::FORBIDDEN)
        .await;
    world.directory = Some(f);
}

#[then("舊保留套件和紀錄維持原狀直到正確輪替")]
async fn valid_rotation(world: &mut PasskeyWorld) {
    let client = world.client.as_ref().unwrap();
    let f = world.directory.as_mut().unwrap();
    f.check_history(client).await;
    f.take(client, f.fallback.as_ref()).await;
    f.rotate_and_check(client).await;
    assert!(sovra_directory_mls::verify_package(
        &f.log,
        device(1).id,
        f.fallback.as_ref().unwrap()
    )
    .is_err());
}

impl Fixture {
    async fn rotate_and_check(&mut self, client: &Client) {
        let replacement = self.package(1, 1, 8, true);
        let record = self
            .rotate(client, &replacement, StatusCode::NO_CONTENT)
            .await;
        self.log
            .update(&[self.log.events()[0], DeviceEvent::FallbackRotated(record)])
            .unwrap();
        self.check_history(client).await;
        self.take(client, Some(&replacement)).await;
    }

    // Model a previously accepted package after its lifetime elapsed, without
    // racing a wall-clock deadline or weakening the live upload checks.
    fn expired(&self, client: &Client, id: u128, fallback: bool) -> KeyPackage {
        let pkg = self.package_with_lifetime(1, 1, id, fallback, Lifetime::init(1, 2));
        self.log.verify_key_package(device(1).id, &pkg).unwrap();
        assert!(sovra_directory_mls::verify_package(&self.log, device(1).id, &pkg).is_err());
        rusqlite::Connection::open(&client.metadata)
            .unwrap()
            .execute(
                "INSERT INTO directory_packages (device_id, package_id, fallback, payload, signature)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                rusqlite::params![
                    device(1).id.0.to_be_bytes(),
                    id.to_be_bytes(),
                    fallback,
                    pkg.bytes,
                    &pkg.signature[..],
                ],
            )
            .unwrap();
        pkg
    }

    async fn upload_valid(&self, client: &Client, id: u128, fallback: bool) -> KeyPackage {
        let pkg = self.package(1, 1, id, fallback);
        client
            .directory("upload", self.upload(&pkg), StatusCode::NO_CONTENT)
            .await;
        pkg
    }
}

#[given("最小 ID 的一般套件已過期")]
async fn expired_head(world: &mut PasskeyWorld) {
    let client = world.client.as_ref().unwrap();
    let f = Fixture::new(client).await;
    let expired = f.package_with_lifetime(1, 1, 1, false, Lifetime::init(1, 2));
    client
        .directory("upload", f.upload(&expired), StatusCode::FORBIDDEN)
        .await;
    f.expired(client, 1, false);
    world.directory = Some(f);
}

#[when("裝置另有有效的一般套件與保留套件")]
async fn later_packages(world: &mut PasskeyWorld) {
    let client = world.client.as_ref().unwrap();
    let f = world.directory.as_mut().unwrap();
    f.regular = Some(f.upload_valid(client, 2, false).await);
    f.fallback = Some(f.upload_valid(client, 3, true).await);
}

#[then("先取得有效的一般套件再取得保留套件")]
async fn take_later_packages(world: &mut PasskeyWorld) {
    let client = world.client.as_ref().unwrap();
    let f = world.directory.as_ref().unwrap();
    f.take(client, f.regular.as_ref()).await;
    f.take(client, f.fallback.as_ref()).await;
}

#[then("已過期與已取用的 ID 都不能上傳新套件")]
async fn reject_reserved_ids(world: &mut PasskeyWorld) {
    let client = world.client.as_ref().unwrap();
    let f = world.directory.as_ref().unwrap();
    for id in [1, 2] {
        let fresh = f.package(1, 1, id, false);
        sovra_directory_mls::verify_package(&f.log, device(1).id, &fresh).unwrap();
        client
            .directory("upload", f.upload(&fresh), StatusCode::FORBIDDEN)
            .await;
    }
    let fresh = f.upload_valid(client, 4, false).await;
    f.take(client, Some(&fresh)).await;
}

#[when("其餘一般套件也過期且保留套件有效")]
async fn expired_regulars(world: &mut PasskeyWorld) {
    let client = world.client.as_ref().unwrap();
    let f = world.directory.as_mut().unwrap();
    f.expired(client, 2, false);
    f.fallback = Some(f.upload_valid(client, 3, true).await);
}

#[then("可重複取得有效的保留套件")]
async fn take_valid_fallback(world: &mut PasskeyWorld) {
    let client = world.client.as_ref().unwrap();
    let f = world.directory.as_ref().unwrap();
    for _ in 0..2 {
        f.take(client, f.fallback.as_ref()).await;
    }
}

#[when("裝置只剩已過期的保留套件")]
async fn expired_fallback(world: &mut PasskeyWorld) {
    let client = world.client.as_ref().unwrap();
    let mut f = Fixture::new(client).await;
    f.fallback = Some(f.expired(client, 7, true));
    world.directory = Some(f);
}

#[then("取用回傳 204 且簽署輪替後能取得新保留套件")]
async fn rotate_expired_fallback(world: &mut PasskeyWorld) {
    let client = world.client.as_ref().unwrap();
    let f = world.directory.as_mut().unwrap();
    f.take(client, None).await;
    let expired = f.package_with_lifetime(1, 1, 8, true, Lifetime::init(1, 2));
    f.rotate(client, &expired, StatusCode::FORBIDDEN).await;
    f.check_history(client).await;
    f.rotate_and_check(client).await;
}

// ---- Gateway against the real directory and passkey sessions ----

type RealGateway = sovra_gateway::Gateway<
    crate::gateway::doubles::MemoryQueue,
    sovra_sequencer::InMemorySequencer,
    sovra_server::gateway::directory::DirectoryDevices,
    sovra_server::gateway::directory::PasskeyAccounts,
    crate::gateway::doubles::TestOutbox,
>;

pub(super) struct GatewayHarness {
    core: RealGateway,
    root: Option<sovra_gateway::SessionId>,
    approved: (
        crate::gateway::doubles::TestOutbox,
        Option<sovra_gateway::SessionId>,
    ),
}

const GROUP: sovra_protocol::GroupId = sovra_protocol::GroupId(0x6A);

fn session_token(client: &Client) -> sovra_ports::server::SessionToken {
    sovra_ports::server::SessionToken(*Uuid::parse_str(client.token()).unwrap().as_bytes())
}

fn connect(
    core: &mut RealGateway,
    client: &Client,
    n: u8,
) -> (
    crate::gateway::doubles::TestOutbox,
    Result<sovra_gateway::SessionId, sovra_ports::server::Refusal>,
) {
    use sovra_ports::server::{DeviceSignature, Frame};
    let challenge = core.challenge(1).unwrap();
    let Frame::Challenge(nonce) = challenge.frame() else {
        unreachable!()
    };
    let signature = key(n).sign(&sovra_gateway::connect_message(&nonce, device(n).id));
    let answer = Frame::Authenticate {
        session: session_token(client),
        device: device(n).id,
        signature: DeviceSignature(signature.to_bytes()),
    };
    let outbox = crate::gateway::doubles::TestOutbox::new(512);
    let result = core.authenticate(challenge, answer, outbox.clone(), 1);
    (outbox, result)
}

#[then("已核准的裝置以目前的 passkey 工作階段通過 gateway 挑戰並收到同角色裝置的訊息")]
async fn gateway_accepts_approved(world: &mut PasskeyWorld) {
    use sovra_gateway::{Accounts, DeviceStatus, Devices};
    use sovra_ports::server::Frame;
    use sovra_queue::Queue;
    use sovra_sequencer::{Leaf, LeafKind, Sequencer};
    use sovra_server::gateway::directory::{DirectoryDevices, PasskeyAccounts};

    let client = world.client.as_ref().unwrap();
    let directory = sovra_server::registry::open_directory(
        rusqlite::Connection::open(&client.metadata).unwrap(),
    )
    .unwrap();
    let mut devices = DirectoryDevices::new(
        directory,
        rusqlite::Connection::open(&client.metadata).unwrap(),
    );
    let accounts = PasskeyAccounts(client.sessions.clone());
    // The account from the passkey session and the directory owner agree,
    // byte for byte.
    let Some(DeviceStatus::Active(owner)) = devices.status(device(2).id).unwrap() else {
        panic!("the approved device is active");
    };
    assert_eq!(owner.signing_key, device(2).signing_key);
    assert_eq!(
        accounts.account(&session_token(client)),
        Some(owner.account)
    );

    let ids = [device(1).id, device(2).id];
    let mut sequencer = sovra_sequencer::InMemorySequencer::new(
        sovra_sequencer::MembershipLimits::default(),
        ids.map(|device| Leaf {
            device,
            kind: LeafKind::Member,
        }),
    );
    sequencer.create_group(GROUP, ids[0], &ids).unwrap();
    let mut queue = crate::gateway::doubles::MemoryQueue::default();
    for id in ids {
        queue.add_member(GROUP, id).unwrap();
    }
    let mut core = sovra_gateway::Gateway::new(
        queue,
        sequencer,
        devices,
        accounts,
        sovra_gateway::Limits::default(),
    );
    let (_, root) = connect(&mut core, client, 1);
    let (outbox, approved) = connect(&mut core, client, 2);
    let (root, approved) = (root.unwrap(), approved.unwrap());
    core.handle(approved, Frame::Resume { group: GROUP });
    let envelope = sovra_protocol::Envelope {
        id: sovra_protocol::MessageId(1),
        group: GROUP,
        sender: device(1).id,
        kind: sovra_protocol::EnvelopeKind::Application,
        epoch: sovra_protocol::Epoch(0),
        ciphertext: b"opaque".to_vec(),
    };
    core.handle(root, Frame::Send(envelope));
    assert!(outbox
        .frames()
        .iter()
        .any(|frame| matches!(frame, Frame::Deliver { seq, .. } if seq.0 == 1)));
    world.gateway = Some(GatewayHarness {
        core,
        root: Some(root),
        approved: (outbox, Some(approved)),
    });
}

#[when("根裝置透過目錄端點撤銷已核准的裝置")]
async fn revoke_approved(world: &mut PasskeyWorld) {
    let client = world.client.as_ref().unwrap();
    let f = world.directory.as_mut().unwrap();
    let position = f.log.next_log_position().unwrap();
    let mut rev = Revocation {
        device: device(2).id,
        revoker: device(1).id,
        signature: [0; 64],
        log_seq: position.seq,
    };
    rev.signature = key(1)
        .sign(&rev.signing_message_v2(f.persona, position.previous_hash))
        .to_bytes();
    let request = json!({
        "persona":id(f.persona.0), "device":id(device(2).id.0), "revoker":id(device(1).id.0),
        "signature":&rev.signature[..], "log_seq":position.seq,
    });
    client
        .directory("revoke", request, StatusCode::NO_CONTENT)
        .await;
    let mut events = f.log.events().to_vec();
    events.push(DeviceEvent::RevokedV2(rev));
    f.log.update(&events).unwrap();
}

#[then("目錄查不到已撤銷裝置的有效金鑰，gateway 拒絕它的續傳、確認與新連線")]
async fn gateway_rejects_revoked(world: &mut PasskeyWorld) {
    use sovra_gateway::Devices;
    use sovra_ports::server::{Frame, Refusal};

    let client = world.client.as_ref().unwrap();
    let harness = world.gateway.as_mut().unwrap();
    assert_eq!(harness.core.devices().status(device(2).id), Ok(None));
    assert!(harness
        .core
        .devices()
        .status(device(1).id)
        .unwrap()
        .is_some());

    let (outbox, session) = &harness.approved;
    let before = outbox.frames().len();
    harness.core.handle(
        session.unwrap(),
        Frame::Ack {
            group: GROUP,
            upto: sovra_protocol::Seq(1),
        },
    );
    let frames = outbox.frames();
    assert_eq!(frames[before..], [Frame::Refused(Refusal::Unauthorized)]);
    assert_eq!(
        harness.core.queue().cursor(GROUP, device(2).id),
        Some(sovra_protocol::Seq(0))
    );
    let (_, again) = connect(&mut harness.core, client, 2);
    assert_eq!(again, Err(Refusal::Unauthorized));
    // The root device keeps its connection and can still be authenticated.
    assert!(harness.core.is_attached(harness.root.unwrap()));
}
