//! One worker for the single server. Snapshot only delivery positions;
//! never hold a database or gateway lock while contacting a push service.
#[path = "push/web.rs"]
mod web;
pub use web::Vapid;

use rusqlite::{params, Connection, OptionalExtension};
use sovra_gateway::push::{Dispatch, Wake};
use sovra_ports::{
    server::{PortError, PushCommand, PushProvider, PushSettings, Refusal},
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
                "SELECT device FROM push_subscription AS sub WHERE
             EXISTS (SELECT 1 FROM push_reminder WHERE device=sub.device AND due<=?1)
             OR EXISTS (SELECT 1 FROM queue_members m JOIN queue_heads h USING(group_id)
                        WHERE m.device_id=sub.device AND h.head>max(m.cursor,m.notified))",
            )?
            .query_map([clock.now_unix()], |r| r.get::<_, [u8; 16]>(0))?
            .collect::<Result<Vec<_>, _>>()?;
        for id in devices {
            let device = DeviceId(u128::from_be_bytes(id));
            let now = clock.now_unix();
            let subscription = self.db()?.query_row(
                "SELECT last_wake, EXISTS(SELECT 1 FROM push_reminder WHERE device=?1 AND due<=?2)
                 FROM push_subscription WHERE device=?1",
                params![id, now],
                |row| Ok((row.get(0)?, row.get::<_, bool>(1)?)),
            ).optional()?;
            let Some((last_wake, reminder_due)) = subscription else {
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
                reminder_due,
                last_wake,
            };
            let sent = match wake.dispatch(clock, provider) {
                Ok(Dispatch::Sent) => true,
                // Record messages covered by the previous wake, but never
                // consume a reminder before a successful post at/after T.
                Ok(Dispatch::Coalesced) if !online && !pending.is_empty() => false,
                _ => continue,
            };

            let mut db = self.db()?;
            let tx = db.transaction()?;
            if sent {
                tx.execute(
                    "UPDATE push_subscription SET last_wake=?2 WHERE device=?1",
                    params![id, clock.now_unix()],
                )?;
                tx.execute(
                    "DELETE FROM push_reminder WHERE device=?1 AND due<=?2",
                    params![id, now],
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
    fn apply(&self, device: DeviceId, command: PushCommand) -> Result<(), Refusal> {
        let id = device.0.to_be_bytes();
        let db = self.db().map_err(|_| Refusal::Unavailable)?;
        match command {
            PushCommand::Subscribe(endpoint) if web::origin(&endpoint).is_some() => db.execute(
                "INSERT INTO push_subscription(device,endpoint) VALUES (?1,?2)
                 ON CONFLICT(device) DO UPDATE SET endpoint=excluded.endpoint",
                params![id, endpoint],
            ),
            PushCommand::Unsubscribe => {
                db.execute("DELETE FROM push_subscription WHERE device=?1", [id])
            }
            PushCommand::Schedule { at, ciphertext }
                if at <= i64::MAX as u64 && !ciphertext.is_empty() && ciphertext.len() <= 65536 =>
            {
                db.execute(
                    "INSERT OR IGNORE INTO push_reminder(device,due,ciphertext) VALUES (?1,?2,?3)",
                    params![id, at, ciphertext],
                )
            }
            _ => return Err(Refusal::Invalid),
        }
        .map(|_| ())
        .map_err(|_| Refusal::Unavailable)
    }
}

pub struct WebPush(pub Store, pub Vapid);

impl PushProvider for WebPush {
    fn wake(&self, device: DeviceId) -> Result<(), PortError> {
        let failed = || PortError("push unavailable".into());
        let endpoint = self.0.endpoint(device).ok().flatten().ok_or_else(failed)?;
        match self.1.send(&endpoint) {
            Some(200..=299) => Ok(()),
            Some(404 | 410) => {
                self.0
                    .db()
                    .map_err(|_| failed())?
                    .execute(
                        "DELETE FROM push_subscription WHERE device=?1 AND endpoint=?2",
                        params![device.0.to_be_bytes(), endpoint],
                    )
                    .map_err(|_| failed())?;
                Err(failed())
            }
            _ => Err(failed()),
        }
    }
}
