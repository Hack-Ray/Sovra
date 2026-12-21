//! One worker for the single server. Snapshot only delivery positions;
//! never hold a database or gateway lock while contacting a push service.
#[path = "push/web.rs"]
mod web;
pub use web::Vapid;

use rusqlite::{params, Connection, OptionalExtension};
use sovra_gateway::push::{Dispatch, Wake};
use sovra_ports::{
    server::{PortError, PushCommand, PushProvider, PushReminder, PushSettings, Refusal},
    Clock,
};
use sovra_protocol::DeviceId;
use std::sync::{Arc, Mutex};

#[derive(Clone)]
pub struct Store(Arc<Mutex<Connection>>);

impl Store {
    pub fn new(connection: Connection) -> Self {
        Self(Arc::new(Mutex::new(connection)))
    }

    fn db(&self) -> rusqlite::Result<std::sync::MutexGuard<'_, Connection>> {
        self.0.lock().map_err(|_| rusqlite::Error::InvalidQuery)
    }

    fn endpoint(&self, device: DeviceId) -> rusqlite::Result<Option<String>> {
        self.db()?
            .query_row(
                "SELECT endpoint FROM push_subscription WHERE device=?1",
                [device.0.to_be_bytes()],
                |r| r.get(0),
            )
            .optional()
    }

    pub fn tick(
        &self,
        clock: &dyn Clock,
        provider: &dyn PushProvider,
        online: impl Fn(DeviceId) -> Option<bool>,
    ) -> rusqlite::Result<()> {
        let devices = self
            .db()?
            .prepare(
                "SELECT device FROM push_subscription AS sub WHERE sub.retry_at<=?1 AND (
             EXISTS (SELECT 1 FROM push_reminder WHERE device=sub.device AND due<=?1 AND notified=0)
             OR EXISTS (SELECT 1 FROM queue_members m JOIN queue_heads h USING(group_id)
                        WHERE m.device_id=sub.device AND h.head>max(m.cursor,m.notified)))",
            )?
            .query_map([clock.now_unix()], |r| r.get::<_, [u8; 16]>(0))?
            .collect::<Result<Vec<_>, _>>()?;
        for id in devices {
            let device = DeviceId(u128::from_be_bytes(id));
            let now = clock.now_unix();
            let subscription = self.db()?.query_row(
                "SELECT last_wake, (SELECT max(id) FROM push_reminder WHERE device=?1 AND due<=?2 AND notified=0),
                        failures, endpoint FROM push_subscription WHERE device=?1",
                params![id, now],
                |row| Ok((row.get(0)?, row.get::<_, Option<i64>>(1)?, row.get::<_, u32>(2)?, row.get::<_, String>(3)?)),
            ).optional()?;
            let Some((last_wake, reminder_id, failures, endpoint)) = subscription else {
                continue;
            };
            let pending = self.db()?.prepare(
                "SELECT m.group_id,h.head FROM queue_members m JOIN queue_heads h USING(group_id)
                 WHERE m.device_id=?1 AND h.head>max(m.cursor,m.notified) AND (
                  EXISTS (SELECT 1 FROM queue_application e WHERE e.group_id=m.group_id
                          AND e.seq>max(m.cursor,m.notified) AND e.sender!=?1)
                  OR EXISTS (SELECT 1 FROM queue_handshake e WHERE e.group_id=m.group_id
                          AND e.seq>max(m.cursor,m.notified) AND e.sender!=?1))"
            )?
            .query_map([id], |row| {
                Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, i64>(1)?))
            })?
            .collect::<Result<Vec<_>, _>>()?;
            let Some(online) = online(device) else {
                continue;
            };
            let wake = Wake {
                device,
                online,
                pending: !pending.is_empty(),
                reminder_due: reminder_id.is_some(),
                last_wake,
            };
            match wake.dispatch(clock, provider) {
                Ok(Dispatch::Sent) => (),
                Ok(_) => continue,
                Err(retry_after) => {
                    let delay = (5u64 << failures.min(10)).min(3600).max(retry_after);
                    let retry_at = clock.now_unix().saturating_add(delay).min(i64::MAX as u64);
                    self.db()?.execute(
                        "UPDATE push_subscription SET retry_at=?3, failures=?4 WHERE device=?1 AND endpoint=?2",
                        params![id, endpoint, retry_at, failures.saturating_add(1)],
                    )?;
                    continue;
                }
            }

            let mut db = self.db()?;
            let tx = db.transaction()?;
            if tx.execute(
                "UPDATE push_subscription SET last_wake=?3, retry_at=0, failures=0
                 WHERE device=?1 AND endpoint=?2",
                params![id, endpoint, clock.now_unix()],
            )? == 0
            {
                continue;
            }
            if let Some(reminder_id) = reminder_id {
                tx.execute(
                    "UPDATE push_reminder SET notified=1 WHERE device=?1 AND due<=?2 AND id<=?3",
                    params![id, now, reminder_id],
                )?;
            }
            if !online {
                for (group, head) in pending {
                    tx.execute(
                        "UPDATE queue_members SET notified=?3 WHERE device_id=?1 AND group_id=?2",
                        params![id, group, head],
                    )?;
                }
            }
            tx.commit()?;
        }
        Ok(())
    }
}

impl PushSettings for Store {
    fn fetch(&self, device: DeviceId) -> Result<Option<PushReminder>, Refusal> {
        self.db().and_then(|db| {
            db.query_row(
                "SELECT id,ciphertext FROM push_reminder WHERE device=?1 AND due<=?2 ORDER BY due,id LIMIT 1",
                params![device.0.to_be_bytes(), sovra_ports::SystemClock.now_unix()],
                |row| Ok(PushReminder { id: row.get(0)?, ciphertext: row.get(1)? }),
            ).optional()
        }).map_err(|_| Refusal::Unavailable)
    }

    fn ack(&self, device: DeviceId, id: u64) -> Result<(), Refusal> {
        let id = i64::try_from(id).map_err(|_| Refusal::Invalid)?;
        self.db()
            .and_then(|db| {
                db.execute(
                    "DELETE FROM push_reminder WHERE device=?1 AND id=?2 AND due<=?3",
                    params![
                        device.0.to_be_bytes(),
                        id,
                        sovra_ports::SystemClock.now_unix()
                    ],
                )
            })
            .map(|_| ())
            .map_err(|_| Refusal::Unavailable)
    }

    fn apply(&self, device: DeviceId, command: PushCommand) -> Result<(), Refusal> {
        let id = device.0.to_be_bytes();
        let mut db = self.db().map_err(|_| Refusal::Unavailable)?;
        let tx = db
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|_| Refusal::Unavailable)?;
        let deactivated: bool = tx
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM queue_deactivated WHERE device_id=?1)",
                [id],
                |row| row.get(0),
            )
            .map_err(|_| Refusal::Unavailable)?;
        if deactivated {
            return Err(Refusal::Unauthorized);
        }
        match command {
            PushCommand::Subscribe(endpoint) if web::origin(&endpoint).is_some() => {
                // Endpoint ownership is exclusively assigned to the subscribing
                // authenticated device. A transfer never moves its reminders.
                tx.execute(
                    "DELETE FROM push_subscription WHERE endpoint=?1 AND device!=?2",
                    params![endpoint, id],
                )
                .map_err(|_| Refusal::Unavailable)?;
                tx.execute(
                    "INSERT INTO push_subscription(device,endpoint) VALUES (?1,?2)
                     ON CONFLICT(device) DO UPDATE SET endpoint=excluded.endpoint, last_wake=NULL,
                         retry_at=0, failures=0 WHERE endpoint!=excluded.endpoint",
                    params![id, endpoint],
                )
            }
            PushCommand::Unsubscribe => {
                tx.execute("DELETE FROM push_subscription WHERE device=?1", [id])
            }
            PushCommand::Schedule { at, ciphertext }
                if at <= i64::MAX as u64 && !ciphertext.is_empty() && ciphertext.len() <= 65536 =>
            {
                tx.execute(
                    "INSERT OR IGNORE INTO push_reminder(device,due,ciphertext) VALUES (?1,?2,?3)",
                    params![id, at, ciphertext],
                )
            }
            _ => return Err(Refusal::Invalid),
        }
        .map_err(|_| Refusal::Unavailable)?;
        tx.commit().map_err(|_| Refusal::Unavailable)
    }
}

pub struct WebPush(pub Store, pub Vapid);

impl PushProvider for WebPush {
    fn wake(&self, device: DeviceId) -> Result<(), PortError> {
        self.wake_with_retry(device, sovra_ports::SystemClock.now_unix())
            .map_err(|_| PortError("push unavailable".into()))
    }

    fn wake_with_retry(&self, device: DeviceId, now: u64) -> Result<(), u64> {
        let endpoint = self.0.endpoint(device).ok().flatten().ok_or(0u64)?;
        let Some((status, retry_after)) = self.1.send(&endpoint, now) else {
            tracing::warn!("push transport failed");
            return Err(0);
        };
        self.0
            .provider_result(device, &endpoint, status, retry_after)
    }
}

impl Store {
    fn provider_result(
        &self,
        device: DeviceId,
        endpoint: &str,
        status: u16,
        retry_after: u64,
    ) -> Result<(), u64> {
        match status {
            200..=299 => Ok(()),
            404 | 410 => {
                self.db()
                    .and_then(|db| {
                        db.execute(
                            "DELETE FROM push_subscription WHERE device=?1 AND endpoint=?2",
                            params![device.0.to_be_bytes(), endpoint],
                        )
                    })
                    .map_err(|_| 0u64)?;
                Err(0)
            }
            _ => {
                tracing::warn!(status, "push provider rejected wake");
                Err(retry_after)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    impl Clock for TestClock {
        fn now_unix(&self) -> u64 {
            self.0
        }
    }
    struct TestClock(u64);

    struct Unavailable(AtomicUsize);
    impl PushProvider for Unavailable {
        fn wake(&self, _: DeviceId) -> Result<(), PortError> {
            unreachable!()
        }

        fn wake_with_retry(&self, _: DeviceId, _: u64) -> Result<(), u64> {
            self.0.fetch_add(1, Ordering::Relaxed);
            Err(30)
        }
    }

    fn migrate(db: Connection) -> Connection {
        for sql in [
            include_str!("../migrations/queue/001_init.sql"),
            include_str!("../migrations/queue/002_entries.sql"),
            include_str!("../migrations/queue/003_cold_handoff.sql"),
            include_str!("../migrations/queue/004_cold_binding.sql"),
            include_str!("../migrations/queue/005_push.sql"),
        ] {
            db.execute_batch(sql).unwrap();
        }
        db
    }

    #[test]
    fn provider_gone_removes_subscription_but_preserves_reminders() {
        let store = Store::new(migrate(Connection::open_in_memory().unwrap()));
        let device = DeviceId(1);
        let url = "https://fcm.googleapis.com/send/test";
        store
            .apply(
                device,
                PushCommand::Schedule {
                    at: 0,
                    ciphertext: vec![0],
                },
            )
            .unwrap();
        for status in [404, 410] {
            store
                .apply(device, PushCommand::Subscribe(url.into()))
                .unwrap();
            assert_eq!(store.provider_result(device, url, status, 0), Err(0));
            assert_eq!(store.endpoint(device).unwrap(), None);
            assert!(store.fetch(device).unwrap().is_some());
        }
    }

    #[test]
    fn deactivation_removes_push_data_and_prevents_resubscribing() {
        use sovra_queue::Queue;

        let uri = "file:push-deactivation?mode=memory&cache=shared";
        let store = Store::new(migrate(Connection::open(uri).unwrap()));
        let device = DeviceId(1);
        let url = "https://fcm.googleapis.com/send/test";
        store
            .apply(device, PushCommand::Subscribe(url.into()))
            .unwrap();
        store
            .apply(
                device,
                PushCommand::Schedule {
                    at: 0,
                    ciphertext: vec![0],
                },
            )
            .unwrap();
        let connection = Connection::open(uri).unwrap();
        let mut queue = sovra_queue_sqlite::SqliteQueue::from_connection(connection, 4).unwrap();
        queue.deactivate(device).unwrap();
        assert_eq!(store.endpoint(device).unwrap(), None);
        assert_eq!(store.fetch(device).unwrap(), None);
        assert_eq!(
            store.apply(device, PushCommand::Subscribe(url.into())),
            Err(Refusal::Unauthorized)
        );
    }

    /// The last active device loses its backlog but stays a member. A release
    /// may stop before or after the position it was last woken for.
    #[test]
    fn a_backlog_release_keeps_push_data_and_neither_repeats_nor_drops_a_wake() {
        use sovra_protocol::{Envelope, EnvelopeKind, Epoch, GroupId, MessageId, Seq};
        use sovra_queue::Queue;

        struct Count(AtomicUsize);
        impl PushProvider for Count {
            fn wake(&self, _: DeviceId) -> Result<(), PortError> {
                self.0.fetch_add(1, Ordering::Relaxed);
                Ok(())
            }
        }

        let uri = "file:push-release?mode=memory&cache=shared";
        let store = Store::new(migrate(Connection::open(uri).unwrap()));
        let connection = Connection::open(uri).unwrap();
        let mut queue = sovra_queue_sqlite::SqliteQueue::from_connection(connection, 4).unwrap();
        let (group, sender, device) = (GroupId(1), DeviceId(1), DeviceId(2));
        for member in [sender, device] {
            queue.add_member(group, member).unwrap();
        }
        let url = "https://fcm.googleapis.com/send/test";
        let reminder = PushCommand::Schedule {
            at: i64::MAX as u64,
            ciphertext: vec![0],
        };
        for command in [PushCommand::Subscribe(url.into()), reminder] {
            store.apply(device, command).unwrap();
        }
        let packet = |id| Envelope {
            id: MessageId(id),
            group,
            sender,
            epoch: Epoch(0),
            kind: EnvelopeKind::Application,
            ciphertext: vec![0],
        };
        let provider = Count(AtomicUsize::new(0));
        let mut now = 0;
        // Passes are too far apart to coalesce.
        let mut wakes = || {
            for _ in 0..2 {
                now += 10;
                store
                    .tick(&TestClock(now), &provider, |_| Some(false))
                    .unwrap();
            }
            provider.0.load(Ordering::Relaxed)
        };

        queue.append(packet(1)).unwrap();
        queue.append(packet(2)).unwrap();
        assert_eq!(wakes(), 1);
        // Woken for 2, released to 1: message 2 waits but was announced.
        queue.release_backlog(group, device, Seq(1)).unwrap();
        assert_eq!(wakes(), 1);
        queue.release_backlog(group, device, Seq(2)).unwrap();
        assert_eq!(wakes(), 1);
        // Released past the last wake: only message 4 is news.
        queue.append(packet(3)).unwrap();
        queue.append(packet(4)).unwrap();
        queue.release_backlog(group, device, Seq(3)).unwrap();
        assert_eq!(wakes(), 2);
        // Everything released before a wake: nothing to announce.
        queue.append(packet(5)).unwrap();
        queue.release_backlog(group, device, Seq(5)).unwrap();
        assert_eq!(wakes(), 2);
        queue.append(packet(6)).unwrap();
        assert_eq!(wakes(), 3);

        assert_eq!(store.endpoint(device).unwrap().as_deref(), Some(url));
        let reminders: i64 = store
            .db()
            .unwrap()
            .query_row("SELECT count(*) FROM push_reminder", [], |row| row.get(0))
            .unwrap();
        assert_eq!(reminders, 1);
    }

    #[test]
    fn provider_backoff_is_persistent_and_endpoint_transfer_is_exclusive() {
        let store = Store::new(migrate(Connection::open_in_memory().unwrap()));
        let first = DeviceId(1);
        let second = DeviceId(2);
        let url = "https://fcm.googleapis.com/send/test";
        for device in [first, second] {
            store
                .apply(device, PushCommand::Subscribe(url.into()))
                .unwrap();
        }
        assert_eq!(store.endpoint(first).unwrap(), None);
        assert_eq!(store.endpoint(second).unwrap().as_deref(), Some(url));
        store
            .apply(
                second,
                PushCommand::Schedule {
                    at: 0,
                    ciphertext: vec![0],
                },
            )
            .unwrap();
        let provider = Unavailable(AtomicUsize::new(0));
        for now in [0, 1, 5, 29, 30] {
            store
                .tick(&TestClock(now), &provider, |_| Some(false))
                .unwrap();
        }
        assert_eq!(provider.0.load(Ordering::Relaxed), 2);
    }
}
