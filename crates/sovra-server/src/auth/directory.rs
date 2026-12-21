//! Authenticated HTTP boundary. No request or response type contains an account.
use axum::{extract::MatchedPath, routing::MethodRouter};
use serde::de::DeserializeOwned;
use serde_json::{json, Value};
use sovra_directory::{
    AccountId, Approval, Device, DeviceEvent, DirectoryError, Enrollment, FallbackRotation,
    KeyPackage, PackageKind, PersonaBootstrap, PersonaId, Requester, Revocation,
};
use sovra_directory_sqlite::SqliteDirectory;
use sovra_protocol::DeviceId;

use super::*;

const GLOBAL: Quota = quota(600);
const fn quota(requests: u32) -> Quota {
    Quota {
        requests,
        window: Duration::from_secs(60),
    }
}

pub(super) struct Directory {
    db: SqliteDirectory,
    pending: Expiring<(Uuid, [u8; 32]), PersonaBootstrap>,
    accounts: Limiter<[u8; 16]>,
}

impl Directory {
    pub(super) fn open(path: &Path) -> Result<Self, DirectoryError> {
        let connection = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_WRITE)
            .map_err(|_| DirectoryError)?;
        connection
            .busy_timeout(BUSY_TIMEOUT)
            .map_err(|_| DirectoryError)?;
        Ok(Self {
            db: crate::registry::open_directory(connection)?,
            pending: Expiring::new(MAX_CHALLENGES, CHALLENGE_TTL),
            accounts: Limiter::new(quota(60), GLOBAL),
        })
    }
}

pub(super) fn routes(client_ip_header: Option<HeaderName>) -> Router<Auth> {
    let gate = Gate {
        limiter: Arc::new(Limiter::new(quota(120), GLOBAL)),
        client_ip_header,
    };
    Router::new()
        .route("/directory/prepare", endpoint(prepare))
        .route("/directory/register", endpoint(register))
        .route("/directory/enroll", endpoint(enroll))
        .route("/directory/revoke", endpoint(revoke))
        .route("/directory/log", endpoint(log))
        .route("/directory/upload", endpoint(upload))
        .route("/directory/rotate", endpoint(rotate))
        .route("/directory/take", endpoint(take))
        .route_layer(middleware::from_fn_with_state(gate, rate_limit::limit))
        .route_layer(middleware::from_fn(audit))
}

#[derive(Clone)]
struct Actor(Uuid);

async fn audit(path: MatchedPath, request: Request, next: Next) -> Response {
    let mut response = next.run(request).await;
    // Only a successfully checked requester persona is attributed. Never log
    // raw paths, rejected claims, account/session identifiers or request data.
    let requester = response
        .extensions_mut()
        .remove::<Actor>()
        .map(|actor| actor.0);
    tracing::info!(
        operation = path.as_str(),
        status = response.status().as_u16(),
        ?requester,
        "directory"
    );
    response
}

struct Session {
    account: AccountId,
    key: [u8; 32],
}
type ResultResponse = Result<Response, DirectoryError>;

fn endpoint<T: DeserializeOwned + Send + 'static>(
    action: fn(&mut Directory, Session, T) -> ResultResponse,
) -> MethodRouter<Auth> {
    post(
        move |State(auth): State<Auth>,
              headers: HeaderMap,
              body: Result<Json<T>, JsonRejection>| async move {
            let token = bearer(&headers)?;
            let body = payload(body)?;
            auth.run(move |service| {
                let account = service.authenticate(token)?.account;
                let directory = &mut service.directory;
                if let Err(wait) = directory.accounts.check(account, Instant::now()) {
                    return Ok(rate_limit::retry_after(wait));
                }
                let session = Session {
                    account: AccountId(u128::from_be_bytes(account)),
                    key: session_key(token),
                };
                Ok(action(directory, session, body)
                    .unwrap_or_else(|_| StatusCode::FORBIDDEN.into_response()))
            })
            .await
        },
    )
}

fn signature(bytes: Vec<u8>) -> Result<[u8; 64], DirectoryError> {
    bytes.try_into().map_err(|_| DirectoryError)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Empty {}

fn prepare(dir: &mut Directory, session: Session, _: Empty) -> ResultResponse {
    let bootstrap = dir.db.prepare_persona(session.account)?;
    let persona = Uuid::from_u128(bootstrap.persona().0);
    dir.pending
        .insert((persona, session.key), bootstrap, Instant::now())
        .map_err(|_| DirectoryError)?;
    Ok(Json(json!({"persona":persona})).into_response())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Registration {
    persona: Uuid,
    device: Uuid,
    signing_key: [u8; 32],
    possession: Vec<u8>,
}

impl Registration {
    fn public_key(&self) -> Device {
        Device {
            id: DeviceId(self.device.as_u128()),
            signing_key: self.signing_key,
        }
    }
}

fn register(dir: &mut Directory, session: Session, req: Registration) -> ResultResponse {
    let bootstrap = dir
        .pending
        .take(&(req.persona, session.key), Instant::now())
        .ok_or(DirectoryError)?;
    dir.db.register_first_device(
        session.account,
        bootstrap,
        req.public_key(),
        signature(req.possession)?,
    )?;
    Ok(StatusCode::NO_CONTENT.into_response())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Approve {
    registration: Registration,
    approver: Uuid,
    approval: Vec<u8>,
    log_seq: u64,
}

fn enroll(dir: &mut Directory, session: Session, req: Approve) -> ResultResponse {
    let target = req.registration;
    dir.db.enroll_device(
        session.account,
        PersonaId(target.persona.as_u128()),
        Enrollment {
            device: target.public_key(),
            possession_sig: signature(target.possession)?,
            approval: Some(Approval {
                approver_device_id: DeviceId(req.approver.as_u128()),
                approval_sig: signature(req.approval)?,
            }),
            log_seq: req.log_seq,
        },
    )?;
    Ok(StatusCode::NO_CONTENT.into_response())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Revoke {
    persona: Uuid,
    device: Uuid,
    revoker: Uuid,
    signature: Vec<u8>,
    log_seq: u64,
}

fn revoke(dir: &mut Directory, session: Session, req: Revoke) -> ResultResponse {
    dir.db.revoke_device(
        session.account,
        PersonaId(req.persona.as_u128()),
        Revocation {
            device: DeviceId(req.device.as_u128()),
            revoker: DeviceId(req.revoker.as_u128()),
            signature: signature(req.signature)?,
            log_seq: req.log_seq,
        },
    )?;
    Ok(StatusCode::NO_CONTENT.into_response())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Lookup {
    persona: Uuid,
}

fn log(dir: &mut Directory, _: Session, req: Lookup) -> ResultResponse {
    let events = dir.db.device_log(PersonaId(req.persona.as_u128()))?;
    Ok(Json(events.into_iter().map(evidence).collect::<Vec<_>>()).into_response())
}

fn evidence(event: DeviceEvent) -> Value {
    let id = Uuid::from_u128;
    match event {
        DeviceEvent::Enrolled(e) | DeviceEvent::EnrolledV2(e) => json!({
            "event":"enrolled", "version": if matches!(event, DeviceEvent::Enrolled(_)) {1} else {2},
            "log_seq":e.log_seq, "device":id(e.device.id.0), "signing_key":e.device.signing_key,
            "possession":&e.possession_sig[..],
            "approver":e.approval.map(|a|id(a.approver_device_id.0)),
            "approval":e.approval.as_ref().map(|a|&a.approval_sig[..])
        }),
        DeviceEvent::Revoked(e) | DeviceEvent::RevokedV2(e) => json!({
            "event":"revoked", "version":if matches!(event, DeviceEvent::Revoked(_)){1}else{2},
            "log_seq":e.log_seq, "device":id(e.device.0), "revoker":id(e.revoker.0),
            "signature":&e.signature[..]
        }),
        DeviceEvent::FallbackRotated(e) => json!({
            "event":"rotated", "version":1, "log_seq":e.log_seq, "device":id(e.device.0),
            "old_id":id(e.old_id), "new_id":id(e.new_id), "content_hash":e.new_package_hash,
            "signature":&e.signature[..]
        }),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Upload {
    persona: Uuid,
    device: Uuid,
    id: Uuid,
    last_resort: bool,
    bytes: Vec<u8>,
    signature: Vec<u8>,
}

impl Upload {
    fn package(self) -> Result<KeyPackage, DirectoryError> {
        Ok(KeyPackage {
            id: self.id.as_u128(),
            kind: if self.last_resort {
                PackageKind::LastResort
            } else {
                PackageKind::OneTime
            },
            bytes: self.bytes,
            signature: signature(self.signature)?,
        })
    }
}

fn upload(dir: &mut Directory, session: Session, req: Upload) -> ResultResponse {
    dir.db.upload_key_package(
        session.account,
        PersonaId(req.persona.as_u128()),
        DeviceId(req.device.as_u128()),
        req.package()?,
    )?;
    Ok(StatusCode::NO_CONTENT.into_response())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Rotate {
    upload: Upload,
    old_id: Uuid,
    log_seq: u64,
    signature: Vec<u8>,
}

fn rotate(dir: &mut Directory, session: Session, req: Rotate) -> ResultResponse {
    let device = DeviceId(req.upload.device.as_u128());
    let persona = PersonaId(req.upload.persona.as_u128());
    let package = req.upload.package()?;
    dir.db.rotate_fallback(
        session.account,
        persona,
        FallbackRotation {
            device,
            old_id: req.old_id.as_u128(),
            new_id: package.id,
            new_package_hash: package.content_hash(),
            log_seq: req.log_seq,
            signature: signature(req.signature)?,
        },
        package,
    )?;
    Ok(StatusCode::NO_CONTENT.into_response())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Take {
    requester: Uuid,
    persona: Uuid,
    device: Uuid,
}

fn take(dir: &mut Directory, session: Session, req: Take) -> ResultResponse {
    let requester = Requester {
        account: session.account,
        persona: PersonaId(req.requester.as_u128()),
    };
    let package = dir.db.take_key_package(
        requester,
        PersonaId(req.persona.as_u128()),
        DeviceId(req.device.as_u128()),
    )?;
    let mut response = match package {
        None => StatusCode::NO_CONTENT.into_response(),
        Some(pkg) => Json(json!({
            "id":Uuid::from_u128(pkg.id), "last_resort":pkg.kind == PackageKind::LastResort,
            "bytes":pkg.bytes, "signature":&pkg.signature[..]
        }))
        .into_response(),
    };
    response.extensions_mut().insert(Actor(req.requester));
    Ok(response)
}
