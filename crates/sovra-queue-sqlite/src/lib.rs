//! SQLite adapter for the offline queue database.

use rusqlite::{params, Connection, OptionalExtension, Row, Transaction, TransactionBehavior};
use sovra_ports::{Clock, SystemClock};
use sovra_protocol::{DeviceId, Envelope, EnvelopeKind, Epoch, GroupId, MessageId, Seq};
use sovra_queue::{AppendError, AppendOutcome, Queue, QueueError};

const QUEUE_APPLICATION_ID: i32 = 0x5356_5155;
const DEDUP_RETENTION_SECONDS: i64 = 24 * 60 * 60;

pub struct SqliteQueue {
    connection: Connection,
    application_quota: u32,
    clock: Box<dyn Clock>,
}

impl SqliteQueue {
    /// Attach to the queue database after the server has migrated it.
    /// The quota is per recipient within each group.
    pub fn from_connection(
        connection: Connection,
        application_quota: u32,
    ) -> Result<Self, QueueError> {
        Self::with_clock(connection, application_quota, SystemClock)
    }

    pub fn with_clock(
        connection: Connection,
        application_quota: u32,
        clock: impl Clock + 'static,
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
        if version != 2 {
            return Err(QueueError::InvalidDatabaseVersion);
        }
        let mut queue = Self {
            connection,
            application_quota,
            clock: Box::new(clock),
        };
        queue.expire_dedup()?;
        Ok(queue)
    }

    /// Expire completed dedup records. Call during idle maintenance as well
    /// as startup; pending records never expire.
    pub fn expire_dedup(&mut self) -> Result<(), QueueError> {
        let now = now(&*self.clock)?;
        let tx = write(&mut self.connection)?;
        purge_expired(&tx, now)?;
        tx.commit().map_err(io_error)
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
        let now = now(&*self.clock)?;
        let tx = write(&mut self.connection)?;
        remove_group_member(&tx, &group.0.to_be_bytes(), &device.0.to_be_bytes(), now)?;
        tx.commit().map_err(io_error)
    }

    fn append(&mut self, envelope: Envelope) -> Result<AppendOutcome, AppendError> {
        let now = now(&*self.clock)?;
        let tx = write(&mut self.connection)?;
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
                 AND (SELECT COUNT(*) FROM queue_application AS entry
                      WHERE entry.group_id = recipient.group_id AND entry.seq > recipient.cursor
                      AND entry.sender != recipient.device_id
                      AND NOT EXISTS (SELECT 1 FROM queue_overflow AS deferred
                                      WHERE deferred.group_id = entry.group_id
                                      AND deferred.device_id = recipient.device_id
                                      AND deferred.seq = entry.seq)) >= ?4",
                params![group, sender, seq, self.application_quota],
            )
            .map_err(io_error)?;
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

        // In a group with no other members, the sender already holds the new message.
        let has_recipient: bool = tx
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM queue_members WHERE group_id = ?1 AND device_id != ?2)",
                params![group, sender],
                |row| row.get(0),
            )
            .map_err(io_error)?;
        if !has_recipient {
            prune(&tx, &group, now)?;
        }
        let outcome = append_outcome(&tx, &group, seq)?;
        tx.commit().map_err(io_error)?;
        Ok(outcome)
    }

    fn pending(
        &self,
        group: GroupId,
        device: DeviceId,
        limit: usize,
    ) -> Result<Vec<(Seq, Envelope)>, QueueError> {
        let tx = self.connection.unchecked_transaction().map_err(io_error)?;
        let group_key = group.0.to_be_bytes();
        let device = device.0.to_be_bytes();
        let cursor = cursor(&tx, &group_key, &device)?.ok_or(QueueError::NotAMember)?;
        let mut query = tx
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
                    group_key,
                    cursor,
                    device,
                    i64::try_from(limit).unwrap_or(i64::MAX)
                ],
                |row| decode(row, group),
            )
            .map_err(io_error)?;
        rows.collect::<Result<_, _>>().map_err(io_error)
    }

    fn ack(&mut self, group: GroupId, device: DeviceId, upto: Seq) -> Result<(), QueueError> {
        let now = now(&*self.clock)?;
        let tx = write(&mut self.connection)?;
        let group = group.0.to_be_bytes();
        let device = device.0.to_be_bytes();
        let current = cursor(&tx, &group, &device)?.ok_or(QueueError::NotAMember)?;
        let upto = i64::try_from(upto.0).map_err(|_| QueueError::AckBeyondHead)?;
        if upto > head(&tx, &group)? {
            return Err(QueueError::AckBeyondHead);
        }
        if upto > current {
            tx.execute(
                "UPDATE queue_members SET cursor = ?3 WHERE group_id = ?1 AND device_id = ?2",
                params![group, device, upto],
            )
            .map_err(io_error)?;
            tx.execute(
                "DELETE FROM queue_overflow WHERE group_id = ?1 AND device_id = ?2 AND seq <= ?3",
                params![group, device, upto],
            )
            .map_err(io_error)?;
            prune(&tx, &group, now)?;
        }
        tx.commit().map_err(io_error)
    }

    fn deactivate(&mut self, device: DeviceId) -> Result<(), QueueError> {
        let now = now(&*self.clock)?;
        let tx = write(&mut self.connection)?;
        let device = device.0.to_be_bytes();
        tx.execute(
            "INSERT INTO queue_deactivated (device_id) VALUES (?1) ON CONFLICT DO NOTHING",
            [device],
        )
        .map_err(io_error)?;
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

fn decode(row: &Row<'_>, group: GroupId) -> rusqlite::Result<(Seq, Envelope)> {
    Ok((
        Seq(row.get(0)?),
        Envelope {
            id: MessageId(u128::from_be_bytes(row.get(1)?)),
            group,
            sender: DeviceId(u128::from_be_bytes(row.get(2)?)),
            epoch: Epoch(u64::from_be_bytes(row.get(3)?)),
            ciphertext: row.get(4)?,
            kind: if row.get(5)? {
                EnvelopeKind::Handshake
            } else {
                EnvelopeKind::Application
            },
        },
    ))
}

fn prune(connection: &Connection, group: &[u8; 16], now: i64) -> Result<(), QueueError> {
    for table in ["queue_application", "queue_handshake"] {
        connection
            .execute(
                &format!(
                    "DELETE FROM {table} AS entry WHERE group_id = ?1
                     AND NOT EXISTS (SELECT 1 FROM queue_members AS recipient
                                     WHERE recipient.group_id = entry.group_id
                                     AND recipient.cursor < entry.seq
                                     AND recipient.device_id != entry.sender)"
                ),
                [group],
            )
            .map_err(io_error)?;
    }
    connection.execute(
        "UPDATE queue_message_ids AS id SET completed_at = ?2
         WHERE id.group_id = ?1 AND id.completed_at IS NULL
         AND NOT EXISTS (SELECT 1 FROM queue_application WHERE group_id = id.group_id AND seq = id.seq)
         AND NOT EXISTS (SELECT 1 FROM queue_handshake WHERE group_id = id.group_id AND seq = id.seq)",
        params![group, now],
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

fn now(clock: &dyn Clock) -> Result<i64, QueueError> {
    i64::try_from(clock.now_unix()).map_err(|_| QueueError::Unavailable)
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
    prune(connection, group, now)
}

#[cfg(test)]
mod tests;
