//! SQLite adapter for the offline queue database.

use rusqlite::{params, Connection, OptionalExtension, Row, Transaction, TransactionBehavior};
use sovra_ports::{
    server::{ColdKey, ColdStorage},
    Clock,
};
use sovra_protocol::{DeviceId, Envelope, EnvelopeKind, Epoch, GroupId, MessageId, Seq};
use sovra_queue::{AppendError, AppendOutcome, Backlog, Queue, QueueError, Recorded};
use std::{ops::RangeInclusive, path::PathBuf, time::Instant};

mod cold;

const QUEUE_APPLICATION_ID: i32 = 0x5356_5155;
const DEDUP_RETENTION_SECONDS: i64 = 24 * 60 * 60;

pub struct SqliteQueue {
    connection: Connection,
    application_quota: u32,
    clock: DedupClock,
    cold_storage: Option<ColdAdapter>,
    last_cold_job: Option<ColdKey>,
}

struct ColdAdapter {
    storage: Box<dyn ColdStorage>,
    external_lock: Option<PathBuf>,
}

impl SqliteQueue {
    /// Attach to the queue database after the server has migrated it.
    /// The quota is per recipient within each group.
    pub fn from_connection(
        connection: Connection,
        application_quota: u32,
    ) -> Result<Self, QueueError> {
        Self::open(connection, application_quota, elapsed_seconds(), None)
    }

    pub fn with_clock(
        connection: Connection,
        application_quota: u32,
        clock: impl Clock + 'static,
    ) -> Result<Self, QueueError> {
        Self::open(
            connection,
            application_quota,
            move || clock.now_unix(),
            None,
        )
    }

    pub fn with_cold_storage(
        connection: Connection,
        application_quota: u32,
        cold_storage: impl ColdStorage + 'static,
    ) -> Result<Self, QueueError> {
        Self::open(
            connection,
            application_quota,
            elapsed_seconds(),
            Some(ColdAdapter {
                storage: Box::new(cold_storage),
                external_lock: None,
            }),
        )
    }

    /// Use a remote adapter that fences delayed writes when it retires an object.
    pub fn with_external_cold_storage(
        connection: Connection,
        application_quota: u32,
        cold_storage: impl ColdStorage + 'static,
    ) -> Result<Self, QueueError> {
        let lock_path = cold::external_lock_path(&connection)?;
        Self::open(
            connection,
            application_quota,
            elapsed_seconds(),
            Some(ColdAdapter {
                storage: Box::new(cold_storage),
                external_lock: Some(lock_path),
            }),
        )
    }

    fn open(
        connection: Connection,
        application_quota: u32,
        sample_time: impl Fn() -> u64 + Send + 'static,
        cold_storage: Option<ColdAdapter>,
    ) -> Result<Self, QueueError> {
        let role: i32 = connection
            .pragma_query_value(None, "application_id", |row| row.get(0))
            .map_err(io_error)?;
        if role != QUEUE_APPLICATION_ID {
            return Err(QueueError::InvalidDatabaseRole);
        }
        let version: i32 = connection
            .pragma_query_value(None, "user_version", |row| row.get(0))
            .map_err(io_error)?;
        if !matches!(version, 3..=5) {
            return Err(QueueError::InvalidDatabaseVersion);
        }
        if cold_storage.is_none() && cold::has_storage_state(&connection)? {
            return Err(QueueError::Unavailable);
        }
        let clock = DedupClock::new(&connection, sample_time)?;
        let mut queue = Self {
            connection,
            application_quota,
            clock,
            cold_storage,
            last_cold_job: None,
        };
        queue.expire_dedup()?;
        Ok(queue)
    }

    /// Run one durable cold upload or cleanup.
    pub fn maintain_cold_storage(&mut self) -> Result<bool, QueueError> {
        let Some(adapter) = self.cold_storage.as_ref() else {
            return Ok(false);
        };
        let external = adapter.external_lock.is_some();
        let _lock = match &adapter.external_lock {
            Some(path) => match cold::try_lock(path)? {
                Some(lock) => Some(lock),
                None => return Ok(false),
            },
            None => None,
        };
        let tx = write(&mut self.connection)?;
        let Some(key) = cold::next_job(&tx, self.last_cold_job)? else {
            return Ok(false);
        };
        self.last_cold_job = Some(key);
        // Persist cleanup responsibility before the first external write.
        cold::start_upload(&tx, key)?;
        tx.commit().map_err(io_error)?;

        if external {
            if let Some(job) = cold::read_job(&self.connection, key)? {
                job.run(adapter.storage.as_ref(), key)?;
                let tx = write(&mut self.connection)?;
                job.finish(&tx, key)?;
                tx.commit().map_err(io_error)?;
            }
        } else {
            let tx = write(&mut self.connection)?;
            if let Some(job) = cold::read_job(&tx, key)? {
                job.run(adapter.storage.as_ref(), key)?;
                job.finish(&tx, key)?;
            }
            tx.commit().map_err(io_error)?;
        }
        Ok(true)
    }

    /// Expire completed dedup records. Call during idle maintenance as well
    /// as startup; pending records never expire.
    pub fn expire_dedup(&mut self) -> Result<(), QueueError> {
        let tx = write(&mut self.connection)?;
        let now = self.clock.advance(&tx)?;
        purge_expired(&tx, now)?;
        tx.commit().map_err(io_error)
    }
}

impl SqliteQueue {
    /// Append, then apply the membership change in the same transaction. A
    /// duplicate returns before the change: it was applied with the original.
    fn append_with(
        &mut self,
        envelope: Envelope,
        add: &[DeviceId],
        remove: &[DeviceId],
    ) -> Result<AppendOutcome, AppendError> {
        let tx = write(&mut self.connection)?;
        let now = self.clock.advance(&tx)?;
        let group = envelope.group.0.to_be_bytes();
        let sender = envelope.sender.0.to_be_bytes();
        let id = envelope.id.0.to_be_bytes();
        let epoch = envelope.epoch.0.to_be_bytes();
        let is_handshake = envelope.kind == EnvelopeKind::Handshake;
        if cursor(&tx, &group, &sender)?.is_none() {
            return Err(AppendError::NotAMember);
        }
        purge_expired(&tx, now)?;

        let prior = tx
            .query_row(
                "SELECT seq, sender, kind, epoch FROM queue_message_ids WHERE group_id = ?1 AND message_id = ?2",
                params![group, id],
                |row| Ok((row.get::<_, i64>(0)?, row.get::<_, [u8; 16]>(1)?,
                          row.get::<_, Option<bool>>(2)?, row.get::<_, Option<[u8; 8]>>(3)?)),
            )
            .optional()
            .map_err(io_error)?;
        if let Some((seq, prior_sender, prior_kind, prior_epoch)) = prior {
            if prior_sender != sender
                || prior_kind != Some(is_handshake)
                || prior_epoch != Some(epoch)
            {
                return Err(AppendError::MessageIdConflict);
            }
            let outcome = append_outcome(&tx, &group, seq)?;
            tx.commit().map_err(io_error)?;
            return Err(AppendError::Duplicate { outcome });
        }

        let seq = head(&tx, &group)?
            .checked_add(1)
            .ok_or(AppendError::SequenceExhausted)?;
        tx.execute(
            "INSERT INTO queue_heads (group_id, head) VALUES (?1, ?2)
             ON CONFLICT (group_id) DO UPDATE SET head = excluded.head",
            params![group, seq],
        )
        .map_err(io_error)?;
        tx.execute(
            "INSERT INTO queue_message_ids (group_id, message_id, sender, seq, kind, epoch)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![group, id, sender, seq, is_handshake, epoch],
        )
        .map_err(io_error)?;
        if !is_handshake {
            tx.execute(
                "INSERT INTO queue_overflow (group_id, device_id, seq)
                 SELECT recipient.group_id, recipient.device_id, ?3
                 FROM queue_members AS recipient
                 WHERE recipient.group_id = ?1 AND recipient.device_id != ?2
                   AND recipient.hot_count >= ?4",
                params![group, sender, seq, self.application_quota],
            )
            .map_err(io_error)?;
            tx.execute(
                "UPDATE queue_members SET hot_count = hot_count + 1
                 WHERE group_id = ?1 AND device_id != ?2 AND hot_count < ?3",
                params![group, sender, self.application_quota],
            )
            .map_err(io_error)?;
            cold::schedule(&tx, &group, seq)?;
        }
        let insert = match envelope.kind {
            EnvelopeKind::Application =>
                "INSERT INTO queue_application (group_id, seq, message_id, sender, epoch, ciphertext)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            EnvelopeKind::Handshake =>
                "INSERT INTO queue_handshake (group_id, seq, message_id, sender, epoch, ciphertext)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        };
        tx.execute(
            insert,
            params![group, seq, id, sender, epoch, envelope.ciphertext],
        )
        .map_err(io_error)?;

        for device in remove {
            remove_group_member(&tx, &group, &device.0.to_be_bytes(), now)?;
        }
        for device in add {
            // A deactivated device never receives again; skipping it keeps
            // the accepted commit deliverable to everyone else.
            tx.execute(
                "INSERT INTO queue_members (group_id, device_id, cursor)
                 SELECT ?1, ?2, ?3
                 WHERE NOT EXISTS (SELECT 1 FROM queue_deactivated WHERE device_id = ?2)
                 ON CONFLICT (group_id, device_id) DO NOTHING",
                params![group, device.0.to_be_bytes(), seq],
            )
            .map_err(io_error)?;
        }

        // In a group with no other members, the sender already holds the new message.
        let has_recipient: bool = tx
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM queue_members WHERE group_id = ?1 AND device_id != ?2)",
                params![group, sender],
                |row| row.get(0),
            )
            .map_err(io_error)?;
        if !has_recipient {
            prune(&tx, &group, seq..=seq, now)?;
        }
        let outcome = append_outcome(&tx, &group, seq)?;
        tx.commit().map_err(io_error)?;
        Ok(outcome)
    }
}

impl Queue for SqliteQueue {
    fn add_member(&mut self, group: GroupId, device: DeviceId) -> Result<(), QueueError> {
        let tx = write(&mut self.connection)?;
        let group = group.0.to_be_bytes();
        let device = device.0.to_be_bytes();
        let deactivated: bool = tx
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM queue_deactivated WHERE device_id = ?1)",
                [device],
                |row| row.get(0),
            )
            .map_err(io_error)?;
        if deactivated {
            return Err(QueueError::DeviceDeactivated);
        }
        let cursor = head(&tx, &group)?;
        tx.execute(
            "INSERT INTO queue_members (group_id, device_id, cursor)
             VALUES (?1, ?2, ?3) ON CONFLICT (group_id, device_id) DO NOTHING",
            params![group, device, cursor],
        )
        .map_err(io_error)?;
        tx.commit().map_err(io_error)
    }

    fn remove_member(&mut self, group: GroupId, device: DeviceId) -> Result<(), QueueError> {
        let tx = write(&mut self.connection)?;
        let now = self.clock.advance(&tx)?;
        remove_group_member(&tx, &group.0.to_be_bytes(), &device.0.to_be_bytes(), now)?;
        tx.commit().map_err(io_error)
    }

    fn append(&mut self, envelope: Envelope) -> Result<AppendOutcome, AppendError> {
        self.append_with(envelope, &[], &[])
    }

    fn append_commit(
        &mut self,
        envelope: Envelope,
        add: &[DeviceId],
        remove: &[DeviceId],
    ) -> Result<AppendOutcome, AppendError> {
        self.append_with(envelope, add, remove)
    }

    fn pending(
        &self,
        group: GroupId,
        device: DeviceId,
        limit: usize,
    ) -> Result<Vec<(Seq, Envelope)>, QueueError> {
        let tx = self.connection.unchecked_transaction().map_err(io_error)?;
        let rows = pending_rows(&tx, group, device, limit)?;
        if rows.iter().all(|entry| entry.ciphertext.is_some()) {
            return rows
                .into_iter()
                .map(|entry| entry.resolve(group, None))
                .collect();
        }

        drop(tx);
        let adapter = self.cold_storage.as_ref().ok_or(QueueError::Unavailable)?;
        if adapter.external_lock.is_some() {
            let resolved: Vec<_> = rows
                .into_iter()
                .map(|entry| {
                    (
                        entry.seq,
                        entry.resolve(group, Some(adapter.storage.as_ref())),
                    )
                })
                .collect();
            let latest = cursor(
                &self.connection,
                &group.0.to_be_bytes(),
                &device.0.to_be_bytes(),
            )?
            .ok_or(QueueError::NotAMember)? as u64;
            return resolved
                .into_iter()
                .filter(|(seq, _)| seq.0 > latest)
                .map(|(_, entry)| entry)
                .collect();
        }
        // Local readers share the writer lock with maintenance.
        let tx = Transaction::new_unchecked(&self.connection, TransactionBehavior::Immediate)
            .map_err(io_error)?;
        pending_rows(&tx, group, device, limit)?
            .into_iter()
            .map(|entry| entry.resolve(group, Some(adapter.storage.as_ref())))
            .collect()
    }

    fn ack(&mut self, group: GroupId, device: DeviceId, upto: Seq) -> Result<(), QueueError> {
        let tx = write(&mut self.connection)?;
        let now = self.clock.advance(&tx)?;
        let group = group.0.to_be_bytes();
        let device = device.0.to_be_bytes();
        let current = cursor(&tx, &group, &device)?.ok_or(QueueError::NotAMember)?;
        let upto = i64::try_from(upto.0).map_err(|_| QueueError::AckBeyondHead)?;
        if upto > head(&tx, &group)? {
            return Err(QueueError::AckBeyondHead);
        }
        if upto > current {
            tx.execute(
                "UPDATE queue_members AS member
                 SET cursor = ?3, hot_count = hot_count - (
                     SELECT count(*) FROM queue_application AS entry
                     WHERE entry.group_id = member.group_id
                       AND entry.seq > member.cursor AND entry.seq <= ?3
                       AND entry.sender != member.device_id
                       AND NOT EXISTS (
                           SELECT 1 FROM queue_overflow AS deferred
                           WHERE deferred.group_id = entry.group_id
                             AND deferred.device_id = member.device_id
                             AND deferred.seq = entry.seq
                       )
                 )
                 WHERE group_id = ?1 AND device_id = ?2",
                params![group, device, upto],
            )
            .map_err(io_error)?;
            tx.execute(
                "DELETE FROM queue_overflow WHERE group_id = ?1 AND device_id = ?2 AND seq BETWEEN ?3 AND ?4",
                params![group, device, current + 1, upto],
            )
            .map_err(io_error)?;
            prune(&tx, &group, current + 1..=upto, now)?;
        }
        tx.commit().map_err(io_error)
    }

    fn backlog(&self, device: DeviceId) -> Result<Vec<Backlog>, QueueError> {
        // One statement, so the head and both checks see the same snapshot.
        let mut statement = self
            .connection
            .prepare_cached(
                "SELECT group_id, head, handshake FROM (
                     SELECT member.group_id, heads.head,
                         EXISTS (SELECT 1 FROM queue_handshake AS entry
                                 WHERE entry.group_id = member.group_id
                                   AND entry.seq > member.cursor
                                   AND entry.sender != member.device_id) AS handshake,
                         EXISTS (SELECT 1 FROM queue_application AS entry
                                 WHERE entry.group_id = member.group_id
                                   AND entry.seq > member.cursor
                                   AND entry.sender != member.device_id) AS application
                     FROM queue_members AS member
                     JOIN queue_heads AS heads USING (group_id)
                     WHERE member.device_id = ?1
                 ) WHERE handshake OR application ORDER BY group_id",
            )
            .map_err(io_error)?;
        let rows = statement
            .query_map([device.0.to_be_bytes()], |row| {
                Ok(Backlog {
                    group: GroupId(u128::from_be_bytes(row.get(0)?)),
                    upto: Seq(row.get(1)?),
                    handshake: row.get(2)?,
                })
            })
            .map_err(io_error)?;
        rows.collect::<Result<_, _>>().map_err(io_error)
    }

    fn deactivate(&mut self, device: DeviceId) -> Result<(), QueueError> {
        let tx = write(&mut self.connection)?;
        let now = self.clock.advance(&tx)?;
        let device = device.0.to_be_bytes();
        tx.execute(
            "INSERT INTO queue_deactivated (device_id) VALUES (?1) ON CONFLICT DO NOTHING",
            [device],
        )
        .map_err(io_error)?;
        let has_push: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE name='push_subscription' AND type='table')",
            [],
            |row| row.get(0),
        ).map_err(io_error)?;
        if has_push {
            tx.execute("DELETE FROM push_subscription WHERE device=?1", [device])
                .map_err(io_error)?;
            tx.execute("DELETE FROM push_reminder WHERE device=?1", [device])
                .map_err(io_error)?;
        }
        let groups: Vec<[u8; 16]> = {
            let mut delete = tx
                .prepare("DELETE FROM queue_members WHERE device_id = ?1 RETURNING group_id")
                .map_err(io_error)?;
            let rows = delete
                .query_map([device], |row| row.get(0))
                .map_err(io_error)?;
            rows.collect::<Result<_, _>>().map_err(io_error)?
        };
        for group in groups {
            release_group_backlog(&tx, &group, &device, now)?;
        }
        tx.commit().map_err(io_error)
    }

    fn handshakes_after(&self, group: GroupId, after: Seq) -> Result<Vec<Seq>, QueueError> {
        let after = i64::try_from(after.0).unwrap_or(i64::MAX);
        let mut statement = self
            .connection
            .prepare_cached(
                "SELECT seq FROM queue_handshake WHERE group_id = ?1 AND seq > ?2 ORDER BY seq",
            )
            .map_err(io_error)?;
        let rows = statement
            .query_map(params![group.0.to_be_bytes(), after], |row| {
                row.get::<_, i64>(0)
            })
            .map_err(io_error)?;
        rows.map(|row| {
            let seq = row.map_err(io_error)?;
            u64::try_from(seq)
                .map(Seq)
                .map_err(|_| QueueError::Unavailable)
        })
        .collect()
    }

    fn recorded(&self, group: GroupId, id: MessageId) -> Result<Option<Recorded>, QueueError> {
        let row = self
            .connection
            .query_row(
                "SELECT seq, sender, kind, epoch FROM queue_message_ids
                 WHERE group_id = ?1 AND message_id = ?2",
                params![group.0.to_be_bytes(), id.0.to_be_bytes()],
                |row| {
                    Ok((
                        row.get::<_, i64>(0)?,
                        row.get::<_, [u8; 16]>(1)?,
                        row.get::<_, Option<bool>>(2)?,
                        row.get::<_, Option<[u8; 8]>>(3)?,
                    ))
                },
            )
            .optional()
            .map_err(io_error)?;
        row.map(|(seq, sender, handshake, epoch)| {
            Ok(Recorded {
                seq: Seq(u64::try_from(seq).map_err(|_| QueueError::Unavailable)?),
                sender: DeviceId(u128::from_be_bytes(sender)),
                kind: handshake.map(|handshake| {
                    if handshake {
                        EnvelopeKind::Handshake
                    } else {
                        EnvelopeKind::Application
                    }
                }),
                epoch: epoch.map(|epoch| Epoch(u64::from_be_bytes(epoch))),
            })
        })
        .transpose()
    }
}

fn write(connection: &mut Connection) -> Result<Transaction<'_>, QueueError> {
    connection
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(io_error)
}

fn io_error(_: rusqlite::Error) -> QueueError {
    // SQL values and connection paths never reach errors returned by the adapter.
    QueueError::Unavailable
}

fn head(connection: &Connection, group: &[u8; 16]) -> Result<i64, QueueError> {
    connection
        .query_row(
            "SELECT head FROM queue_heads WHERE group_id = ?1",
            [group],
            |row| row.get(0),
        )
        .optional()
        .map(|head| head.unwrap_or(0))
        .map_err(io_error)
}

fn cursor(
    connection: &Connection,
    group: &[u8; 16],
    device: &[u8; 16],
) -> Result<Option<i64>, QueueError> {
    connection
        .query_row(
            "SELECT cursor FROM queue_members WHERE group_id = ?1 AND device_id = ?2",
            params![group, device],
            |row| row.get(0),
        )
        .optional()
        .map_err(io_error)
}

struct PendingEntry {
    seq: Seq,
    id: MessageId,
    sender: DeviceId,
    epoch: Epoch,
    kind: EnvelopeKind,
    ciphertext: Option<Vec<u8>>,
}

impl PendingEntry {
    fn decode(row: &Row<'_>) -> rusqlite::Result<Self> {
        Ok(Self {
            seq: Seq(row.get(0)?),
            id: MessageId(u128::from_be_bytes(row.get(1)?)),
            sender: DeviceId(u128::from_be_bytes(row.get(2)?)),
            epoch: Epoch(u64::from_be_bytes(row.get(3)?)),
            ciphertext: row.get(4)?,
            kind: if row.get(5)? {
                EnvelopeKind::Handshake
            } else {
                EnvelopeKind::Application
            },
        })
    }

    fn resolve(
        self,
        group: GroupId,
        storage: Option<&dyn ColdStorage>,
    ) -> Result<(Seq, Envelope), QueueError> {
        let ciphertext = match self.ciphertext {
            Some(ciphertext) => ciphertext,
            None => storage
                .ok_or(QueueError::Unavailable)?
                .get(ColdKey {
                    group,
                    seq: self.seq,
                })
                .map_err(|_| QueueError::Unavailable)?,
        };
        Ok((
            self.seq,
            Envelope {
                id: self.id,
                group,
                sender: self.sender,
                epoch: self.epoch,
                kind: self.kind,
                ciphertext,
            },
        ))
    }
}

fn pending_rows(
    connection: &Connection,
    group: GroupId,
    device: DeviceId,
    limit: usize,
) -> Result<Vec<PendingEntry>, QueueError> {
    let group = group.0.to_be_bytes();
    let device = device.0.to_be_bytes();
    let cursor = cursor(connection, &group, &device)?.ok_or(QueueError::NotAMember)?;
    let mut query = connection
        .prepare_cached(
            "SELECT seq, message_id, sender, epoch, ciphertext, 0 AS handshake
             FROM queue_application WHERE group_id = ?1 AND seq > ?2 AND sender != ?3
             UNION ALL
             SELECT seq, message_id, sender, epoch, ciphertext, 1 AS handshake
             FROM queue_handshake WHERE group_id = ?1 AND seq > ?2 AND sender != ?3
             ORDER BY seq LIMIT ?4",
        )
        .map_err(io_error)?;
    let rows = query
        .query_map(
            params![
                group,
                cursor,
                device,
                i64::try_from(limit).unwrap_or(i64::MAX)
            ],
            PendingEntry::decode,
        )
        .map_err(io_error)?;
    rows.collect::<Result<_, _>>().map_err(io_error)
}

fn prune(
    connection: &Connection,
    group: &[u8; 16],
    seq: RangeInclusive<i64>,
    now: i64,
) -> Result<(), QueueError> {
    cold::retire_finished(connection, group, &seq)?;
    cold::release_local_payloads(connection, group, &seq)?;

    for table in ["queue_application", "queue_handshake"] {
        connection
            .execute(
                &format!(
                    "DELETE FROM {table} AS entry WHERE group_id = ?1 AND entry.seq BETWEEN ?2 AND ?3
                     AND NOT EXISTS (SELECT 1 FROM queue_members AS recipient
                                     WHERE recipient.group_id = entry.group_id
                                     AND recipient.cursor < entry.seq
                                     AND recipient.device_id != entry.sender)"
                ),
                params![group, seq.start(), seq.end()],
            )
            .map_err(io_error)?;
    }
    connection.execute(
        "UPDATE queue_message_ids AS id SET completed_at = ?4
         WHERE id.group_id = ?1 AND id.seq BETWEEN ?2 AND ?3 AND id.completed_at IS NULL
         AND NOT EXISTS (SELECT 1 FROM queue_application WHERE group_id = id.group_id AND seq = id.seq)
         AND NOT EXISTS (SELECT 1 FROM queue_handshake WHERE group_id = id.group_id AND seq = id.seq)",
        params![group, seq.start(), seq.end(), now],
    ).map_err(io_error)?;
    Ok(())
}

fn append_outcome(
    connection: &Connection,
    group: &[u8; 16],
    seq: i64,
) -> Result<AppendOutcome, QueueError> {
    let mut query = connection.prepare_cached(
        "SELECT device_id FROM queue_overflow WHERE group_id = ?1 AND seq = ?2 ORDER BY device_id"
    ).map_err(io_error)?;
    let rows = query
        .query_map(params![group, seq], |row| {
            Ok(DeviceId(u128::from_be_bytes(row.get(0)?)))
        })
        .map_err(io_error)?;
    let cold_recipients = rows.collect::<Result<_, _>>().map_err(io_error)?;
    Ok(AppendOutcome {
        seq: Seq(seq as u64),
        cold_recipients,
    })
}

struct DedupClock {
    sample: Box<dyn Fn() -> u64 + Send>,
    started_at: u64,
    durable_base: i64,
}

impl DedupClock {
    fn new(
        connection: &Connection,
        sample: impl Fn() -> u64 + Send + 'static,
    ) -> Result<Self, QueueError> {
        let durable_base = connection
            .query_row(
                "SELECT logical_now FROM queue_dedup_clock WHERE singleton = 1",
                [],
                |row| row.get(0),
            )
            .map_err(io_error)?;
        Ok(Self {
            started_at: sample(),
            sample: Box::new(sample),
            durable_base,
        })
    }

    fn advance(&self, tx: &Transaction<'_>) -> Result<i64, QueueError> {
        let elapsed = (self.sample)().saturating_sub(self.started_at);
        let elapsed = i64::try_from(elapsed).map_err(|_| QueueError::Unavailable)?;
        let candidate = self
            .durable_base
            .checked_add(elapsed)
            .ok_or(QueueError::Unavailable)?;
        tx.query_row(
            "UPDATE queue_dedup_clock SET logical_now = max(logical_now, ?1)
             WHERE singleton = 1 RETURNING logical_now",
            [candidate],
            |row| row.get(0),
        )
        .map_err(io_error)
    }
}

fn elapsed_seconds() -> impl Fn() -> u64 {
    let start = Instant::now();
    move || start.elapsed().as_secs()
}

fn purge_expired(connection: &Connection, now: i64) -> Result<(), QueueError> {
    if now >= DEDUP_RETENTION_SECONDS {
        connection
            .execute(
                "DELETE FROM queue_message_ids WHERE completed_at <= ?1",
                [now - DEDUP_RETENTION_SECONDS],
            )
            .map_err(io_error)?;
    }
    Ok(())
}

fn remove_group_member(
    connection: &Connection,
    group: &[u8; 16],
    device: &[u8; 16],
    now: i64,
) -> Result<(), QueueError> {
    connection
        .execute(
            "DELETE FROM queue_members WHERE group_id = ?1 AND device_id = ?2",
            params![group, device],
        )
        .map_err(io_error)?;
    release_group_backlog(connection, group, device, now)
}

fn release_group_backlog(
    connection: &Connection,
    group: &[u8; 16],
    device: &[u8; 16],
    now: i64,
) -> Result<(), QueueError> {
    connection
        .execute(
            "DELETE FROM queue_overflow WHERE group_id = ?1 AND device_id = ?2",
            params![group, device],
        )
        .map_err(io_error)?;
    prune(connection, group, 1..=i64::MAX, now)
}

#[cfg(test)]
mod tests;
