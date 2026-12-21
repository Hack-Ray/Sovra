use std::sync::atomic::{AtomicUsize, Ordering};

use cucumber::{given, then, when};
use rusqlite::{params, Connection};
use sovra_ports::{
    server::{PortError, PushCommand, PushProvider, PushSettings},
    Clock,
};
use sovra_protocol::DeviceId;
use sovra_server::push::Store;

const DEVICE: DeviceId = DeviceId(1);

#[derive(Default)]
struct FakeClock(u64);

impl Clock for FakeClock {
    fn now_unix(&self) -> u64 {
        self.0
    }
}

#[derive(Default)]
struct Recorder(AtomicUsize);
impl PushProvider for Recorder {
    fn wake(&self, device: DeviceId) -> Result<(), PortError> {
        // PushProvider exposes no payload field.
        assert_eq!(device, DEVICE);
        self.0.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }
}

#[derive(cucumber::World)]
pub struct PushWorld {
    clock: FakeClock,
    recorder: Recorder,
    db: Connection,
    store: Store,
    online: bool,
}

impl std::fmt::Debug for PushWorld {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PushWorld")
    }
}

impl Default for PushWorld {
    fn default() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let uri = format!(
            "file:push-{}?mode=memory&cache=shared",
            NEXT.fetch_add(1, Ordering::Relaxed)
        );
        let db = Connection::open(&uri).unwrap();
        for sql in [
            include_str!("../../../../crates/sovra-server/migrations/queue/001_init.sql"),
            include_str!("../../../../crates/sovra-server/migrations/queue/002_entries.sql"),
            include_str!("../../../../crates/sovra-server/migrations/queue/003_cold_handoff.sql"),
            include_str!("../../../../crates/sovra-server/migrations/queue/004_cold_binding.sql"),
            include_str!("../../../../crates/sovra-server/migrations/queue/005_push.sql"),
        ] {
            db.execute_batch(sql).unwrap();
        }
        db.execute(
            "INSERT INTO queue_members(group_id,device_id,cursor) VALUES (x'01',?1,0)",
            [DEVICE.0.to_be_bytes()],
        )
        .unwrap();
        db.execute("INSERT INTO queue_heads VALUES (x'01',0)", [])
            .unwrap();
        let store = Store::new(Connection::open(uri).unwrap());
        Self {
            db,
            store,
            clock: FakeClock::default(),
            recorder: Recorder::default(),
            online: false,
        }
    }
}

impl PushWorld {
    fn tick(&self) {
        self.store
            .tick(&self.clock, &self.recorder, |_| Some(self.online))
            .unwrap();
    }
    fn append(&mut self, online: bool) {
        self.online = online;
        self.db
            .execute("UPDATE queue_heads SET head=head+1", [])
            .unwrap();
        self.db.execute("INSERT INTO queue_application SELECT group_id,head,randomblob(16),?1,zeroblob(8),randomblob(16) FROM queue_heads",params![2u128.to_be_bytes()]).unwrap();
        self.tick();
    }
}

#[given("已核准的裝置已訂閱推播")]
fn subscribe(w: &mut PushWorld) {
    w.store
        .apply(
            DEVICE,
            PushCommand::Subscribe("https://fcm.googleapis.com/send/test".into()),
        )
        .unwrap();
}

#[when("在線時有待收訊息")]
fn online(w: &mut PushWorld) {
    w.append(true);
}

#[when("離線時有待收訊息")]
fn offline(w: &mut PushWorld) {
    w.append(false);
}

#[when("儲存十秒後的加密提醒")]
fn schedule(w: &mut PushWorld) {
    w.store
        .apply(
            DEVICE,
            PushCommand::Schedule {
                at: w.clock.0 + 10,
                ciphertext: vec![0; 32],
            },
        )
        .unwrap();
    w.tick();
}

#[when("裝置取消訂閱")]
fn unsubscribe(w: &mut PushWorld) {
    w.store.apply(DEVICE, PushCommand::Unsubscribe).unwrap();
}

#[when("經過九秒")]
fn nine(w: &mut PushWorld) {
    w.clock.0 += 9;
    w.tick();
}

#[when("再經過一秒")]
fn one(w: &mut PushWorld) {
    w.clock.0 += 1;
    w.tick();
}

#[then("沒有推播")]
fn none(w: &mut PushWorld) {
    assert_eq!(w.recorder.0.load(Ordering::Relaxed), 0);
}

#[then("只有一次空白推播")]
fn once(w: &mut PushWorld) {
    assert_eq!(w.recorder.0.load(Ordering::Relaxed), 1);
}

#[then("共有兩次空白推播")]
fn twice(w: &mut PushWorld) {
    assert_eq!(w.recorder.0.load(Ordering::Relaxed), 2);
}

#[when("裝置取回到期提醒")]
fn fetch(w: &mut PushWorld) {
    let reminder = w.store.fetch(DEVICE).unwrap().unwrap();
    assert_eq!(reminder.ciphertext, vec![0; 32]);
}

#[then("提醒在確認前可重取，確認後才移除")]
fn confirm(w: &mut PushWorld) {
    let reminder = w.store.fetch(DEVICE).unwrap().unwrap();
    w.store.ack(DeviceId(2), reminder.id).unwrap();
    assert_eq!(w.store.fetch(DEVICE).unwrap(), Some(reminder.clone()));
    w.store.ack(DEVICE, reminder.id).unwrap();
    assert_eq!(w.store.fetch(DEVICE).unwrap(), None);
}
