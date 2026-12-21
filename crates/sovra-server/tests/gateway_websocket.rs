//! Gateway over a real WebSocket, with the SQLite queue and sequencer.
//! Device status and passkey sessions are fixed test doubles.

use std::{collections::HashMap, net::SocketAddr, sync::Arc, time::Duration};

use ed25519_dalek::{Signer, SigningKey};
use futures_util::{SinkExt, StreamExt};
use rusqlite::Connection;
use sovra_gateway::{
    connect_message, Account, Accounts, DeviceKey, DeviceStatus, Devices, Gateway, Limits,
    Unavailable,
};
use sovra_ports::{
    server::{DeviceSignature, Frame, Notice, SessionToken},
    SystemClock,
};
use sovra_protocol::{DeviceId, Envelope, EnvelopeKind, Epoch, GroupId, MessageId, Seq};
use sovra_queue::Queue;
use sovra_queue_sqlite::SqliteQueue;
use sovra_sequencer::{Leaf, LeafKind, MembershipLimits, Sequencer};
use sovra_sequencer_sqlite::{
    provision_registered_leaf, SqliteSequencer, DEPARTING_SCHEMA, REGISTRY_SCHEMA, SCHEMA,
};
use sovra_server::gateway::{websocket, wire, Driver, Settings};
use tokio::net::TcpStream;
use tokio_tungstenite::{tungstenite::Message, MaybeTlsStream, WebSocketStream};

const GROUP: GroupId = GroupId(0x47);
const OTHER: GroupId = GroupId(0x48);
const A: DeviceId = DeviceId(0xA1);
const B: DeviceId = DeviceId(0xB1);
const WAIT: Duration = Duration::from_secs(30);

struct Fixed(HashMap<DeviceId, DeviceKey>);

impl Devices for Fixed {
    fn status(&mut self, device: DeviceId) -> Result<Option<DeviceStatus>, Unavailable> {
        Ok(self.0.get(&device).copied().map(DeviceStatus::Active))
    }

    fn seen(&mut self, _: &[DeviceId]) -> Result<Vec<DeviceId>, Unavailable> {
        Ok(vec![])
    }

    fn notices(&mut self, _: DeviceId) -> Result<Vec<Notice>, Unavailable> {
        Ok(vec![])
    }

    fn acknowledge(&mut self, _: DeviceId, _: Notice) -> Result<(), Unavailable> {
        Ok(())
    }
}

struct Signed;

impl Accounts for Signed {
    fn account(&self, session: &SessionToken) -> Option<Account> {
        Some(Account(u128::from_be_bytes(session.0)))
    }
}

fn key(device: DeviceId) -> SigningKey {
    SigningKey::from_bytes(&[device.0 as u8; 32])
}

fn account(device: DeviceId) -> Account {
    Account(device.0 << 8)
}

fn sqlite_queue() -> SqliteQueue {
    let connection = Connection::open_in_memory().unwrap();
    connection
        .execute_batch(concat!(
            include_str!("../migrations/queue/001_init.sql"),
            include_str!("../migrations/queue/002_entries.sql"),
            include_str!("../migrations/queue/003_cold_handoff.sql"),
        ))
        .unwrap();
    let mut queue = SqliteQueue::from_connection(connection, 10_000).unwrap();
    for group in [GROUP, OTHER] {
        for device in [A, B] {
            queue.add_member(group, device).unwrap();
        }
    }
    queue
}

fn sqlite_sequencer() -> SqliteSequencer {
    let connection = Connection::open_in_memory().unwrap();
    connection.execute_batch(SCHEMA).unwrap();
    connection.execute_batch(REGISTRY_SCHEMA).unwrap();
    connection.execute_batch(DEPARTING_SCHEMA).unwrap();
    for device in [A, B] {
        let leaf = Leaf {
            device,
            kind: LeafKind::Member,
        };
        provision_registered_leaf(&connection, leaf).unwrap();
    }
    let mut sequencer = SqliteSequencer::new(connection, MembershipLimits::default()).unwrap();
    sequencer.create_group(GROUP, A, &[A, B]).unwrap();
    sequencer.create_group(OTHER, A, &[A, B]).unwrap();
    sequencer
}

async fn start(limits: Limits, settings: Settings) -> SocketAddr {
    let devices = Fixed(
        [A, B]
            .into_iter()
            .map(|device| {
                let key = DeviceKey {
                    account: account(device),
                    signing_key: key(device).verifying_key().to_bytes(),
                };
                (device, key)
            })
            .collect(),
    );
    let gateway = Gateway::new(sqlite_queue(), sqlite_sequencer(), devices, Signed, limits);
    let driver = Driver::new(gateway, Arc::new(SystemClock), settings);
    let (router, transport) = websocket::websocket(16);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, router).await });
    tokio::spawn(async move { driver.serve(transport).await });
    address
}

type Socket = WebSocketStream<MaybeTlsStream<TcpStream>>;

struct Client {
    socket: Socket,
}

impl Client {
    async fn connect(address: SocketAddr, device: DeviceId) -> Self {
        let (socket, _) = tokio_tungstenite::connect_async(format!("ws://{address}/gateway"))
            .await
            .unwrap();
        let mut client = Self { socket };
        let Some(Frame::Challenge(nonce)) = client.next().await else {
            panic!("expected a challenge");
        };
        let signature = key(device).sign(&connect_message(&nonce, device));
        client
            .send(Frame::Authenticate {
                session: SessionToken(account(device).0.to_be_bytes()),
                device,
                signature: DeviceSignature(signature.to_bytes()),
            })
            .await;
        assert_eq!(client.next().await, Some(Frame::Ready));
        client
    }

    async fn send(&mut self, frame: Frame) {
        self.socket
            .send(Message::Text(wire::encode(&frame).into()))
            .await
            .unwrap();
    }

    /// The next frame, or `None` once the server closed the connection.
    async fn next(&mut self) -> Option<Frame> {
        loop {
            let next = tokio::time::timeout(WAIT, self.socket.next())
                .await
                .expect("the server neither sent nor closed");
            match next {
                Some(Ok(Message::Text(text))) => return Some(wire::decode(&text).unwrap()),
                Some(Ok(Message::Close(_)) | Err(_)) | None => return None,
                Some(Ok(_)) => {}
            }
        }
    }

    /// Nothing arrives within a short wait.
    async fn quiet(&mut self) -> bool {
        tokio::time::timeout(Duration::from_millis(300), self.socket.next())
            .await
            .is_err()
    }

    async fn post(&mut self, sender: DeviceId, id: u128, size: usize) -> Seq {
        self.post_in(GROUP, sender, id, size).await
    }

    async fn post_in(&mut self, group: GroupId, sender: DeviceId, id: u128, size: usize) -> Seq {
        let envelope = Envelope {
            id: MessageId(id),
            group,
            sender,
            kind: EnvelopeKind::Application,
            epoch: Epoch(0),
            ciphertext: vec![(id % 251) as u8; size],
        };
        self.send(Frame::Send(envelope)).await;
        loop {
            match self.next().await {
                Some(Frame::Accepted { id: got, seq }) if got == MessageId(id) => return seq,
                Some(Frame::Deliver { .. }) => {}
                other => panic!("unexpected answer {other:?}"),
            }
        }
    }

    async fn delivery(&mut self) -> (Seq, MessageId) {
        match self.next().await {
            Some(Frame::Deliver { seq, envelope, .. }) => (seq, envelope.id),
            other => panic!("expected a delivery, got {other:?}"),
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_devices_exchange_and_a_reconnect_catches_up_without_duplicates() {
    let address = start(Limits::default(), Settings::default()).await;
    let mut a = Client::connect(address, A).await;
    let mut b = Client::connect(address, B).await;
    a.send(Frame::Resume { group: GROUP }).await;
    b.send(Frame::Resume { group: GROUP }).await;

    assert_eq!(a.post(A, 1, 16).await, Seq(1));
    assert_eq!(b.delivery().await, (Seq(1), MessageId(1)));
    assert_eq!(b.post(B, 2, 16).await, Seq(2));
    assert_eq!(a.delivery().await, (Seq(2), MessageId(2)));

    // B leaves without acknowledging seq 1; A keeps sending and resends one.
    drop(b);
    assert_eq!(a.post(A, 3, 16).await, Seq(3));
    assert_eq!(a.post(A, 4, 16).await, Seq(4));
    assert_eq!(a.post(A, 3, 16).await, Seq(3));

    let mut b = Client::connect(address, B).await;
    b.send(Frame::Resume { group: GROUP }).await;
    let mut received = vec![];
    for _ in 0..3 {
        received.push(b.delivery().await);
    }
    assert_eq!(
        received,
        [
            (Seq(1), MessageId(1)),
            (Seq(3), MessageId(3)),
            (Seq(4), MessageId(4))
        ]
    );
    assert!(b.quiet().await, "no duplicate deliveries");
    b.send(Frame::Ack {
        group: GROUP,
        upto: Seq(4),
    })
    .await;
    drop(b);

    let mut b = Client::connect(address, B).await;
    b.send(Frame::Resume { group: GROUP }).await;
    assert!(b.quiet().await, "acknowledged entries are not redelivered");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stalled_client_is_disconnected_and_resumes_without_loss() {
    const COUNT: u128 = 40;
    const SIZE: usize = 64 * 1024;
    let limits = Limits {
        batch: 4,
        batch_bytes: 256 * 1024,
        max_unacked: 8,
        max_unacked_bytes: 512 * 1024,
        stall_secs: 1,
        ..Limits::default()
    };
    let settings = Settings {
        sweep_interval: Duration::from_millis(200),
        ..Settings::default()
    };
    let address = start(limits, settings).await;
    let mut a = Client::connect(address, A).await;
    let mut b = Client::connect(address, B).await;
    b.send(Frame::Resume { group: GROUP }).await;

    // B stops reading and acknowledging while A keeps sending.
    for id in 1..=COUNT {
        assert_eq!(a.post(A, id, SIZE).await, Seq(id as u64));
    }
    tokio::time::sleep(Duration::from_secs(3)).await;

    // B finds at most one window of deliveries, then the closed connection.
    let mut before = 0;
    while let Some(frame) = b.next().await {
        assert!(matches!(frame, Frame::Deliver { .. }), "{frame:?}");
        before += 1;
    }
    assert!(before <= limits.max_unacked, "the window bounds deliveries");

    let mut b = Client::connect(address, B).await;
    b.send(Frame::Resume { group: GROUP }).await;
    let mut expected = 1;
    while expected <= COUNT as u64 {
        let mut last = None;
        for _ in 0..limits.batch {
            if expected > COUNT as u64 {
                break;
            }
            let (seq, id) = b.delivery().await;
            assert_eq!((seq, id), (Seq(expected), MessageId(u128::from(expected))));
            last = Some(seq);
            expected += 1;
        }
        b.send(Frame::Ack {
            group: GROUP,
            upto: last.unwrap(),
        })
        .await;
    }
    assert!(b.quiet().await, "nothing is delivered twice");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_client_that_reads_and_acknowledges_one_at_a_time_stays_connected() {
    const COUNT: u128 = 60;
    let limits = Limits {
        max_unacked: 4,
        stall_secs: 1,
        ..Limits::default()
    };
    let settings = Settings {
        sweep_interval: Duration::from_millis(100),
        ..Settings::default()
    };
    let address = start(limits, settings).await;
    let mut a = Client::connect(address, A).await;
    let mut b = Client::connect(address, B).await;
    b.send(Frame::Resume { group: GROUP }).await;
    let sender = tokio::spawn(async move {
        for id in 1..=COUNT {
            a.post(A, id, 32 * 1024).await;
        }
        a
    });
    for expected in 1..=COUNT as u64 {
        let (seq, id) = b.delivery().await;
        assert_eq!((seq, id), (Seq(expected), MessageId(u128::from(expected))));
        // A slow reader: each delivery takes longer than one sweep.
        tokio::time::sleep(Duration::from_millis(30)).await;
        b.send(Frame::Ack {
            group: GROUP,
            upto: seq,
        })
        .await;
    }
    let _a = sender.await.unwrap();
    assert!(b.quiet().await, "still connected and nothing extra arrives");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_groups_share_one_window_and_are_served_in_turn() {
    const COUNT: u64 = 150;
    let limits = Limits {
        max_unacked: 16,
        ..Limits::default()
    };
    // Room for a full window and a few answers only: a per-group window
    // would overflow this buffer.
    let settings = Settings {
        reply_frames: 4,
        ..Settings::default()
    };
    let address = start(limits, settings).await;
    let mut a = Client::connect(address, A).await;
    for n in 1..=COUNT {
        a.post_in(GROUP, A, u128::from(n), 256).await;
        a.post_in(OTHER, A, 1_000 + u128::from(n), 256).await;
    }

    let mut b = Client::connect(address, B).await;
    b.send(Frame::Resume { group: GROUP }).await;
    b.send(Frame::Resume { group: OTHER }).await;
    let mut received: Vec<(GroupId, Seq)> = vec![];
    while received.len() < 2 * COUNT as usize {
        let Some(Frame::Deliver { seq, envelope, .. }) = b.next().await else {
            panic!("connection closed after {} deliveries", received.len());
        };
        received.push((envelope.group, seq));
        b.send(Frame::Ack {
            group: envelope.group,
            upto: seq,
        })
        .await;
    }
    for group in [GROUP, OTHER] {
        let seqs: Vec<_> = received
            .iter()
            .filter(|(got, _)| *got == group)
            .map(|(_, seq)| seq.0)
            .collect();
        assert_eq!(seqs, (1..=COUNT).collect::<Vec<_>>());
    }
    let head = &received[..2 * limits.max_unacked];
    assert!(head.iter().any(|(group, _)| *group == GROUP));
    assert!(head.iter().any(|(group, _)| *group == OTHER));
    assert!(b.quiet().await, "still connected and nothing extra arrives");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_undecodable_frame_closes_the_connection() {
    let address = start(Limits::default(), Settings::default()).await;
    let mut a = Client::connect(address, A).await;
    a.socket
        .send(Message::Text("{\"type\":\"ack\"}".into()))
        .await
        .unwrap();
    assert_eq!(
        a.next().await,
        Some(Frame::Refused(sovra_ports::server::Refusal::Invalid))
    );
    assert_eq!(a.next().await, None);
}
