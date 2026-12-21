//! Last contact, reminders and deactivation of devices (ADR-0002).
//!
//! The 90-day decision and its effects share one write transaction per
//! persona. A device that made contact first is no longer expired, and a
//! device whose deactivation committed first is refused by `seen`.

use rusqlite::{params, Connection, OptionalExtension};
use sovra_directory::{
    activity::{self, Activity, Decision, Reminded, DAY_SECS, REMINDER_DAYS},
    Directory, DirectoryError, PersonaId,
};
use sovra_protocol::{DeviceId, GroupId, Seq};

use crate::{load_persona, sql, SqliteDirectory};

/// A pending reminder that a device of the same persona is about to expire.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Reminder {
    pub device: DeviceId,
    pub day: u32,
    pub deactivate_at: u64,
}

/// Entries up to `upto` were released while the device was away.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ClearedBacklog {
    pub group: GroupId,
    pub upto: Seq,
    /// A commit was among them, so the device has to rejoin the group.
    pub rejoin: bool,
}

/// What one review did. `failed` counts personas left for the next review.
#[derive(Debug, Default, Eq, PartialEq)]
pub struct Review {
    pub reminded: usize,
    pub deactivated: usize,
    /// Last active devices whose backlog is due for release.
    pub clear: Vec<DeviceId>,
    pub failed: usize,
}

impl SqliteDirectory {
    /// Record contact with authenticated devices now. Returns those that are
    /// no longer active; their record is left unchanged.
    pub fn seen(&mut self, devices: &[DeviceId]) -> Result<Vec<DeviceId>, DirectoryError> {
        let now = self.now()?;
        self.write(|db| {
            let mut inactive = Vec::new();
            for &device in devices {
                if !record_contact(db, device, now)? {
                    inactive.push(device);
                }
            }
            Ok(inactive)
        })
    }

    /// Apply the inactivity rules to every persona. Devices without a contact
    /// record, such as those approved before the upgrade, start counting now.
    /// Interrupted reviews resume with the next call: each persona's reminders
    /// and deactivations commit together or not at all.
    pub fn review_activity(&mut self) -> Result<Review, DirectoryError> {
        let now = self.now()?;
        let absent_since = now.saturating_sub(i64::from(REMINDER_DAYS[0]) * DAY_SECS as i64);
        let personas = self.write(|db| {
            sql(db.execute(
                "INSERT INTO device_activity (device_id, last_seen_at)
                 SELECT device_id, ?1 FROM directory_device_ids AS known
                 WHERE NOT EXISTS (
                     SELECT 1 FROM device_activity WHERE device_id = known.device_id
                 )",
                [now],
            ))?;
            let mut statement = sql(db.prepare_cached(
                "SELECT DISTINCT persona_id FROM device_activity
                 JOIN directory_device_ids USING (device_id)
                 WHERE state = 'active' AND last_seen_at <= ?1",
            ))?;
            let rows = sql(statement.query_map([absent_since], |row| row.get(0)))?;
            sql(rows.collect::<Result<Vec<[u8; 16]>, _>>())
        })?;

        let mut review = Review::default();
        for persona in personas {
            let persona = PersonaId(u128::from_be_bytes(persona));
            match self.review_persona(persona, now) {
                Ok(done) => {
                    review.reminded += done.reminded;
                    review.deactivated += done.deactivated;
                    review.clear.extend(done.clear);
                }
                Err(DirectoryError) => review.failed += 1,
            }
        }
        Ok(review)
    }

    fn review_persona(&mut self, persona: PersonaId, now: i64) -> Result<Review, DirectoryError> {
        let hooks = self.hooks;
        self.write(|db| {
            let devices = active_devices(db, persona)?;
            let mut done = Review::default();
            for decision in activity::review(&devices, now as u64) {
                match decision {
                    Decision::Remind {
                        device,
                        day,
                        deactivate_at,
                    } => {
                        let recipients = devices.iter().map(|other| other.device);
                        for recipient in recipients.filter(|other| *other != device) {
                            sql(db.execute(
                                "INSERT INTO device_reminders VALUES (?1, ?2, ?3, ?4)
                                 ON CONFLICT (recipient_id, device_id) DO UPDATE
                                 SET day = excluded.day, deactivate_at = excluded.deactivate_at",
                                params![
                                    recipient.0.to_be_bytes(),
                                    device.0.to_be_bytes(),
                                    day,
                                    signed(deactivate_at)?
                                ],
                            ))?;
                        }
                        sql(db.execute(
                            "UPDATE device_activity SET reminded_day = ?2, reminded_at = ?3
                             WHERE device_id = ?1",
                            params![device.0.to_be_bytes(), day, now],
                        ))?;
                        done.reminded += 1;
                    }
                    Decision::Deactivate(device) => {
                        close(db, device, "deactivated")?;
                        sql(db.execute(
                            "UPDATE directory_packages SET payload = NULL, signature = NULL
                             WHERE device_id = ?1 AND payload IS NOT NULL",
                            [device.0.to_be_bytes()],
                        ))?;
                        (hooks.deactivated)(db, device)?;
                        done.deactivated += 1;
                    }
                    Decision::ClearBacklog(device) => done.clear.push(device),
                }
            }
            Ok(done)
        })
    }

    /// Record which entries a persona's last active device loses, before the
    /// queue releases them. The decision is made again in this transaction:
    /// `false` means the device returned or is no longer the last one, and
    /// nothing may be released.
    pub fn record_cleared(
        &mut self,
        device: DeviceId,
        cleared: &[ClearedBacklog],
    ) -> Result<bool, DirectoryError> {
        let now = self.now()?;
        self.write(|db| {
            let persona = persona_of(db, device)?.ok_or(DirectoryError)?;
            let decisions = activity::review(&active_devices(db, persona)?, now as u64);
            if !decisions.contains(&Decision::ClearBacklog(device)) {
                return Ok(false);
            }
            for entry in cleared {
                sql(db.execute(
                    "INSERT INTO device_cleared_backlogs (device_id, group_id, upto, rejoin)
                     VALUES (?1, ?2, ?3, ?4)
                     ON CONFLICT (device_id, group_id) DO UPDATE
                     SET upto = excluded.upto, rejoin = max(rejoin, excluded.rejoin), released = 0
                     WHERE excluded.upto > upto",
                    params![
                        device.0.to_be_bytes(),
                        entry.group.0.to_be_bytes(),
                        signed(entry.upto.0)?,
                        entry.rejoin
                    ],
                ))?;
            }
            Ok(true)
        })
    }

    /// Recorded releases the queue has not confirmed yet.
    pub fn unreleased_backlogs(&self) -> Result<Vec<(DeviceId, ClearedBacklog)>, DirectoryError> {
        let mut statement = sql(self.connection.prepare_cached(
            "SELECT group_id, upto, rejoin, device_id FROM device_cleared_backlogs
             WHERE released = 0 ORDER BY device_id, group_id",
        ))?;
        let rows = sql(statement.query_map([], |row| {
            Ok((
                DeviceId(u128::from_be_bytes(row.get(3)?)),
                cleared_backlog(row)?,
            ))
        }))?;
        sql(rows.collect())
    }

    pub fn confirm_released(
        &mut self,
        device: DeviceId,
        cleared: ClearedBacklog,
    ) -> Result<(), DirectoryError> {
        sql(self.connection.execute(
            "UPDATE device_cleared_backlogs SET released = 1
             WHERE device_id = ?1 AND group_id = ?2 AND upto = ?3",
            params![
                device.0.to_be_bytes(),
                cleared.group.0.to_be_bytes(),
                signed(cleared.upto.0)?
            ],
        ))?;
        Ok(())
    }

    /// Releases this device has not acknowledged.
    pub fn cleared_backlogs(
        &self,
        device: DeviceId,
    ) -> Result<Vec<ClearedBacklog>, DirectoryError> {
        let mut statement = sql(self.connection.prepare_cached(
            "SELECT group_id, upto, rejoin FROM device_cleared_backlogs
             WHERE device_id = ?1 ORDER BY group_id",
        ))?;
        let rows = sql(statement.query_map([device.0.to_be_bytes()], cleared_backlog))?;
        sql(rows.collect())
    }

    /// Reminders this device has not acknowledged.
    pub fn reminders(&self, recipient: DeviceId) -> Result<Vec<Reminder>, DirectoryError> {
        let mut statement = sql(self.connection.prepare_cached(
            "SELECT device_id, day, deactivate_at FROM device_reminders
             WHERE recipient_id = ?1 ORDER BY device_id",
        ))?;
        let rows = sql(statement.query_map([recipient.0.to_be_bytes()], |row| {
            Ok(Reminder {
                device: DeviceId(u128::from_be_bytes(row.get(0)?)),
                day: row.get(1)?,
                deactivate_at: row.get(2)?,
            })
        }))?;
        sql(rows.collect())
    }

    /// Forget a reminder its recipient received. A newer one stays.
    pub fn acknowledge_reminder(
        &mut self,
        recipient: DeviceId,
        device: DeviceId,
        day: u32,
    ) -> Result<(), DirectoryError> {
        sql(self.connection.execute(
            "DELETE FROM device_reminders WHERE recipient_id = ?1 AND device_id = ?2 AND day = ?3",
            params![recipient.0.to_be_bytes(), device.0.to_be_bytes(), day],
        ))?;
        Ok(())
    }

    /// Forget a release its device has handled. A later one stays. One the
    /// queue has not carried out stays too and is reported again, so the queue
    /// still drops commits the device no longer needs after rejoining.
    pub fn acknowledge_cleared(
        &mut self,
        device: DeviceId,
        group: GroupId,
        upto: Seq,
    ) -> Result<(), DirectoryError> {
        let Ok(upto) = signed(upto.0) else {
            return Ok(());
        };
        sql(self.connection.execute(
            "DELETE FROM device_cleared_backlogs
             WHERE device_id = ?1 AND group_id = ?2 AND upto = ?3 AND released = 1",
            params![device.0.to_be_bytes(), group.0.to_be_bytes(), upto],
        ))?;
        Ok(())
    }

    pub(super) fn now(&self) -> Result<i64, DirectoryError> {
        signed(self.clock.now_unix())
    }
}

/// Reset a device's absence and withdraw reminders about it. `false` when it
/// is no longer active.
pub(super) fn record_contact(
    db: &Connection,
    device: DeviceId,
    now: i64,
) -> Result<bool, DirectoryError> {
    let device = device.0.to_be_bytes();
    let recorded = sql(db.execute(
        "INSERT INTO device_activity (device_id, last_seen_at) VALUES (?1, ?2)
         ON CONFLICT (device_id) DO UPDATE
         SET last_seen_at = max(last_seen_at, excluded.last_seen_at),
             reminded_day = 0, reminded_at = 0
         WHERE state = 'active'",
        params![device, now],
    ))?;
    if recorded == 0 {
        return Ok(false);
    }
    sql(db.execute(
        "DELETE FROM device_reminders WHERE device_id = ?1",
        [device],
    ))?;
    Ok(true)
}

/// Record that a device was revoked or deactivated and drop its notices.
pub(super) fn close(db: &Connection, device: DeviceId, state: &str) -> Result<(), DirectoryError> {
    let device = device.0.to_be_bytes();
    sql(db.execute(
        "INSERT INTO device_activity (device_id, state, last_seen_at) VALUES (?1, ?2, 0)
         ON CONFLICT (device_id) DO UPDATE SET state = excluded.state",
        params![device, state],
    ))?;
    for statement in [
        "DELETE FROM device_reminders WHERE recipient_id = ?1 OR device_id = ?1",
        "DELETE FROM device_cleared_backlogs WHERE device_id = ?1",
    ] {
        sql(db.execute(statement, [device]))?;
    }
    Ok(())
}

pub(super) fn deactivated(
    db: &Connection,
    persona: PersonaId,
) -> Result<Vec<DeviceId>, DirectoryError> {
    let mut statement = sql(db.prepare_cached(
        "SELECT device_id FROM directory_device_ids JOIN device_activity USING (device_id)
         WHERE persona_id = ?1 AND state = 'deactivated'",
    ))?;
    let rows = sql(statement.query_map([persona.0.to_be_bytes()], |row| {
        Ok(DeviceId(u128::from_be_bytes(row.get(0)?)))
    }))?;
    sql(rows.collect())
}

pub(super) fn persona_of(
    db: &Connection,
    device: DeviceId,
) -> Result<Option<PersonaId>, DirectoryError> {
    sql(db
        .query_row(
            "SELECT persona_id FROM directory_device_ids WHERE device_id = ?1",
            [device.0.to_be_bytes()],
            |row| Ok(PersonaId(u128::from_be_bytes(row.get(0)?))),
        )
        .optional())
}

/// The persona's active devices with their last contact. The signed log
/// decides who is active, so a device revoked before the upgrade is closed
/// here instead of counting as a survivor.
fn active_devices(db: &Connection, persona: PersonaId) -> Result<Vec<Activity>, DirectoryError> {
    let mut directory = Directory::default();
    load_persona(db, &mut directory, persona)?;
    let mut statement = sql(db.prepare_cached(
        "SELECT device_id, last_seen_at, reminded_day, reminded_at
         FROM directory_device_ids JOIN device_activity USING (device_id)
         WHERE persona_id = ?1 AND state = 'active' ORDER BY device_id",
    ))?;
    let rows = sql(statement.query_map([persona.0.to_be_bytes()], |row| {
        let day: u32 = row.get(2)?;
        let at = row.get(3)?;
        Ok(Activity {
            device: DeviceId(u128::from_be_bytes(row.get(0)?)),
            last_seen: row.get(1)?,
            reminded: (day > 0).then_some(Reminded { day, at }),
        })
    }))?;
    let recorded = sql(rows.collect::<Result<Vec<_>, _>>())?;
    let mut active = Vec::new();
    for device in recorded {
        if directory.device(persona, device.device).is_some() {
            active.push(device);
        } else {
            close(db, device.device, "revoked")?;
        }
    }
    Ok(active)
}

fn cleared_backlog(row: &rusqlite::Row<'_>) -> rusqlite::Result<ClearedBacklog> {
    Ok(ClearedBacklog {
        group: GroupId(u128::from_be_bytes(row.get(0)?)),
        upto: Seq(row.get(1)?),
        rejoin: row.get(2)?,
    })
}

/// SQLite integers are signed.
fn signed(value: u64) -> Result<i64, DirectoryError> {
    i64::try_from(value).map_err(|_| DirectoryError)
}
