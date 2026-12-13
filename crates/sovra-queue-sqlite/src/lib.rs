//! SQLite adapter for the offline queue database.

use rusqlite::{params, Connection, OptionalExtension, Row, Transaction, TransactionBehavior};
use sovra_protocol::{DeviceId, Envelope, EnvelopeKind, Epoch, GroupId, MessageId, Seq};
use sovra_queue::{AppendError, Queue, QueueError};

const QUEUE_APPLICATION_ID: i32 = 0x5356_5155;

pub struct SqliteQueue {
    connection: Connection,
    application_quota: u32,
}

impl SqliteQueue {
    /// Initialize the queue tables on the queue-role connection from server
    /// startup. The quota counts unacknowledged application envelopes per
    /// recipient, across all groups.
    pub fn from_connection(
        mut connection: Connection,
        application_quota: u32,
    ) -> Result<Self, QueueError> {
        let role = connection
            .pragma_query_value(None, "application_id", |row| row.get::<_, i32>(0))
            .map_err(io_error)?;
        if role != QUEUE_APPLICATION_ID {
            return Err(QueueError::InvalidDatabaseRole);
        }
        let tx = write(&mut connection)?;
        tx.execute_batch(include_str!("../migrations/001_queue.sql"))
            .map_err(io_error)?;
        tx.commit().map_err(io_error)?;
        Ok(Self {
            connection,
            application_quota,
        })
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

    fn append(&mut self, envelope: Envelope) -> Result<Seq, AppendError> {
        let tx = write(&mut self.connection)?;
        let group = envelope.group.0.to_be_bytes();
        let sender = envelope.sender.0.to_be_bytes();
        let id = envelope.id.0.to_be_bytes();
        let epoch = envelope.epoch.0.to_be_bytes();
        if cursor(&tx, &group, &sender)?.is_none() {
            return Err(AppendError::NotAMember);
        }

        let prior = tx
            .query_row(
                "SELECT seq, sender FROM queue_message_ids WHERE group_id = ?1 AND message_id = ?2",
                params![group, id],
                |row| Ok((row.get::<_, u64>(0)?, row.get::<_, [u8; 16]>(1)?)),
            )
            .optional()
            .map_err(io_error)?;
        if let Some((seq, prior_sender)) = prior {
            return Err(if prior_sender == sender {
                AppendError::Duplicate { seq: Seq(seq) }
            } else {
                AppendError::MessageIdConflict
            });
        }

        if envelope.kind == EnvelopeKind::Application {
            let full_device = tx
                .query_row(
                    "SELECT recipient.device_id FROM queue_members AS recipient
                     WHERE recipient.group_id = ?1 AND recipient.device_id != ?2
                         AND (SELECT COUNT(*) FROM queue_members AS membership
                              JOIN queue_application AS app
                                ON app.group_id = membership.group_id
                                AND app.seq > membership.cursor
                                AND app.sender != membership.device_id
                              WHERE membership.device_id = recipient.device_id) >= ?3
                     ORDER BY recipient.device_id LIMIT 1",
                    params![group, sender, self.application_quota],
                    |row| row.get::<_, [u8; 16]>(0),
                )
                .optional()
                .map_err(io_error)?;
            if let Some(device) = full_device {
                return Err(AppendError::QuotaExceeded {
                    device: DeviceId(u128::from_be_bytes(device)),
                });
            }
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
            "INSERT INTO queue_message_ids (group_id, message_id, sender, seq) VALUES (?1, ?2, ?3, ?4)",
            params![group, id, sender, seq],
        )
        .map_err(io_error)?;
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
            prune(&tx, &group)?;
        }
        tx.commit().map_err(io_error)?;
        Ok(Seq(seq as u64))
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
            prune(&tx, &group)?;
        }
        tx.commit().map_err(io_error)
    }

    fn deactivate(&mut self, device: DeviceId) -> Result<(), QueueError> {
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
            prune(&tx, &group)?;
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

fn prune(connection: &Connection, group: &[u8; 16]) -> Result<(), QueueError> {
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
    Ok(())
}

#[cfg(test)]
mod tests;
