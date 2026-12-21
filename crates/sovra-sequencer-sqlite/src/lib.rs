use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use sovra_protocol::{DeviceId, Epoch, GroupId};
use sovra_sequencer::{
    CommitError, Leaf, LeafKind, Membership, MembershipChange, MembershipLimits, Sequencer,
};

/// Applied by the server to its metadata database.
pub const SCHEMA: &str = include_str!("../migrations/002_sequencer.sql");
pub const REGISTRY_SCHEMA: &str = include_str!("../migrations/003_registered_leaves.sql");
pub const DEPARTING_SCHEMA: &str = include_str!("../migrations/007_departing_leaves.sql");

/// Trusted registration code provisions an approved device through its own
/// metadata connection. The wire sequencer exposes no registration method.
pub fn provision_registered_leaf(connection: &Connection, leaf: Leaf) -> Result<(), CommitError> {
    let inserted = storage(connection.execute(
        "INSERT INTO sequencer_registered_leaves (device_id, executor) VALUES (?1, ?2)
         ON CONFLICT (device_id) DO NOTHING",
        params![leaf.device.0.to_be_bytes(), leaf.kind == LeafKind::Executor],
    ))?;
    if inserted == 0 {
        return Err(CommitError::AlreadyExists);
    }
    Ok(())
}

/// Stops a revoked device from being added to a group. Existing rosters change
/// only through a commit.
pub fn retire_registered_leaf(
    connection: &Connection,
    device: DeviceId,
) -> Result<(), CommitError> {
    storage(connection.execute(
        "DELETE FROM sequencer_registered_leaves WHERE device_id = ?1",
        [device.0.to_be_bytes()],
    ))?;
    Ok(())
}

/// Takes a deactivated device off every roster, in the caller's transaction.
/// Its MLS leaves stay recorded until members commit their removal.
pub fn depart_groups(connection: &Connection, device: DeviceId) -> Result<(), CommitError> {
    let device = device.0.to_be_bytes();
    storage(connection.execute(
        "INSERT INTO group_departing_leaves (group_id, device_id, executor)
         SELECT group_id, device_id, executor FROM group_leaves WHERE device_id = ?1",
        [device],
    ))?;
    storage(connection.execute("DELETE FROM group_leaves WHERE device_id = ?1", [device]))?;
    Ok(())
}

/// Deactivated devices still waiting for a Remove commit in the groups of
/// `member`.
pub fn departing_leaves(
    connection: &Connection,
    member: DeviceId,
) -> Result<Vec<(GroupId, DeviceId)>, CommitError> {
    let mut statement = storage(connection.prepare_cached(
        "SELECT departing.group_id, departing.device_id
         FROM group_departing_leaves AS departing
         JOIN group_leaves AS leaf
           ON leaf.group_id = departing.group_id AND leaf.device_id = ?1
         ORDER BY departing.group_id, departing.device_id",
    ))?;
    let rows = storage(statement.query_map([member.0.to_be_bytes()], |row| {
        Ok((
            GroupId(u128::from_be_bytes(row.get(0)?)),
            DeviceId(u128::from_be_bytes(row.get(1)?)),
        ))
    }))?;
    storage(rows.collect())
}

#[derive(Debug)]
pub struct SqliteSequencer {
    connection: Connection,
    limits: MembershipLimits,
}

impl SqliteSequencer {
    pub fn new(connection: Connection, limits: MembershipLimits) -> Result<Self, CommitError> {
        storage(connection.pragma_update(None, "foreign_keys", true))?;
        let enabled = storage(
            connection.pragma_query_value(None, "foreign_keys", |row| row.get::<_, bool>(0)),
        )?;
        if !enabled {
            return Err(CommitError::Storage);
        }
        Ok(Self { connection, limits })
    }
}

impl Sequencer for SqliteSequencer {
    fn create_group(
        &mut self,
        group: GroupId,
        creator: DeviceId,
        leaves: &[DeviceId],
    ) -> Result<(), CommitError> {
        let group = group.0.to_be_bytes();
        let tx = storage(
            self.connection
                .transaction_with_behavior(TransactionBehavior::Immediate),
        )?;
        let created = storage(tx.execute(
            "INSERT INTO groups (id, epoch) VALUES (?1, 0) ON CONFLICT (id) DO NOTHING",
            [&group],
        ))?;
        if created == 0 {
            return Err(CommitError::AlreadyExists);
        }
        let leaves = resolve_registered(&tx, leaves)?;
        Membership::from_leaves(creator, &leaves, self.limits)?;
        for leaf in &leaves {
            insert_leaf(&tx, &group, leaf)?;
        }
        storage(tx.commit())
    }

    fn accept_commit(
        &mut self,
        group: GroupId,
        seen: Epoch,
        sender: DeviceId,
        change: MembershipChange<'_>,
    ) -> Result<Epoch, CommitError> {
        let group = group.0.to_be_bytes();
        let tx = storage(
            self.connection
                .transaction_with_behavior(TransactionBehavior::Immediate),
        )?;
        let current = read_epoch(&tx, &group)?;
        let membership = read_roster(&tx, &group)?;
        // Read in the same transaction as the epoch update, so a revocation
        // that has committed is always seen.
        if membership.contains(sender) && !is_registered(&tx, sender)? {
            return Err(CommitError::UnregisteredSender);
        }
        let next = membership.next_epoch(current, seen, sender)?;
        let add = resolve_registered(&tx, change.add)?;
        membership.with_change(&add, change.remove, self.limits)?;
        // IMMEDIATE serializes roster updates across connections. The SQL CAS
        // is a second check on the epoch read inside that transaction.
        compare_and_advance_epoch(&tx, &group, current)?;
        for device in change.remove {
            let mut affected = 0;
            for statement in [
                "DELETE FROM group_leaves WHERE group_id = ?1 AND device_id = ?2",
                "DELETE FROM group_departing_leaves WHERE group_id = ?1 AND device_id = ?2",
            ] {
                affected += storage(tx.execute(statement, params![group, device.0.to_be_bytes()]))?;
            }
            if affected != 1 {
                return Err(CommitError::Storage);
            }
        }
        for leaf in &add {
            insert_leaf(&tx, &group, leaf)?;
        }
        storage(tx.commit())?;
        Ok(next)
    }

    fn recipients(
        &mut self,
        group: GroupId,
        sender: DeviceId,
    ) -> Result<Vec<DeviceId>, CommitError> {
        let group = group.0.to_be_bytes();
        let tx = storage(self.connection.transaction())?;
        read_epoch(&tx, &group)?;
        let recipients = read_registered_recipients(&tx, &group, sender)?;
        storage(tx.commit())?;
        Ok(recipients)
    }

    fn epoch(&mut self, group: GroupId) -> Result<Epoch, CommitError> {
        read_epoch(&self.connection, &group.0.to_be_bytes())
    }
}

fn read_registered_recipients(
    connection: &Connection,
    group: &[u8; 16],
    sender: DeviceId,
) -> Result<Vec<DeviceId>, CommitError> {
    let mut statement = storage(connection.prepare(
        "SELECT leaf.device_id, registered.device_id IS NOT NULL
         FROM group_leaves AS leaf
         LEFT JOIN sequencer_registered_leaves AS registered USING (device_id)
         WHERE leaf.group_id = ?1 ORDER BY leaf.device_id",
    ))?;
    let rows = storage(statement.query_map([group], |row| {
        let device: [u8; 16] = row.get(0)?;
        Ok((
            DeviceId(u128::from_be_bytes(device)),
            row.get::<_, bool>(1)?,
        ))
    }))?;
    let mut sender_registered = None;
    let mut recipients = Vec::new();
    for row in rows {
        let (device, registered) = storage(row)?;
        if device == sender {
            sender_registered = Some(registered);
        } else if registered {
            recipients.push(device);
        }
    }
    match sender_registered {
        Some(true) => Ok(recipients),
        Some(false) => Err(CommitError::UnregisteredSender),
        None => Err(CommitError::NotAMember),
    }
}

fn is_registered(connection: &Connection, device: DeviceId) -> Result<bool, CommitError> {
    storage(connection.query_row(
        "SELECT EXISTS(SELECT 1 FROM sequencer_registered_leaves WHERE device_id = ?1)",
        [device.0.to_be_bytes()],
        |row| row.get(0),
    ))
}

fn resolve_registered(
    connection: &Connection,
    devices: &[DeviceId],
) -> Result<Vec<Leaf>, CommitError> {
    let mut statement = storage(
        connection.prepare("SELECT executor FROM sequencer_registered_leaves WHERE device_id = ?1"),
    )?;
    devices
        .iter()
        .map(|&device| {
            let executor = storage(
                statement
                    .query_row([device.0.to_be_bytes()], |row| row.get::<_, bool>(0))
                    .optional(),
            )?
            .ok_or(CommitError::UnregisteredLeaf)?;
            let kind = if executor {
                LeafKind::Executor
            } else {
                LeafKind::Member
            };
            Ok(Leaf { device, kind })
        })
        .collect()
}

fn read_epoch(connection: &Connection, group: &[u8; 16]) -> Result<Epoch, CommitError> {
    let epoch = storage(
        connection
            .query_row("SELECT epoch FROM groups WHERE id = ?1", [group], |row| {
                row.get::<_, i64>(0)
            })
            .optional(),
    )?
    .ok_or(CommitError::UnknownGroup)?;
    u64::try_from(epoch)
        .map(Epoch)
        .map_err(|_| CommitError::Storage)
}

fn compare_and_advance_epoch(
    connection: &Connection,
    group: &[u8; 16],
    expected: Epoch,
) -> Result<(), CommitError> {
    let affected = storage(connection.execute(
        "UPDATE groups SET epoch = epoch + 1 WHERE id = ?1 AND epoch = ?2",
        params![group, expected.0 as i64],
    ))?;
    if affected != 1 {
        return Err(CommitError::Conflict {
            current: read_epoch(connection, group)?,
        });
    }
    Ok(())
}

fn read_roster(connection: &Connection, group: &[u8; 16]) -> Result<Membership, CommitError> {
    let read = |sql: &str| {
        let mut statement = storage(connection.prepare(sql))?;
        let leaves = storage(statement.query_map([group], |row| {
            let bytes: [u8; 16] = row.get(0)?;
            let kind = if row.get::<_, bool>(1)? {
                LeafKind::Executor
            } else {
                LeafKind::Member
            };
            Ok(Leaf {
                device: DeviceId(u128::from_be_bytes(bytes)),
                kind,
            })
        }))?;
        storage(leaves.collect::<rusqlite::Result<Vec<_>>>())
    };
    Ok(Membership::from_stored(
        read("SELECT device_id, executor FROM group_leaves WHERE group_id = ?1")?,
        read("SELECT device_id, executor FROM group_departing_leaves WHERE group_id = ?1")?,
    ))
}

fn insert_leaf(connection: &Connection, group: &[u8; 16], leaf: &Leaf) -> Result<(), CommitError> {
    let inserted = storage(connection.execute(
        "INSERT INTO group_leaves (group_id, device_id, executor) VALUES (?1, ?2, ?3)",
        params![
            group,
            leaf.device.0.to_be_bytes(),
            leaf.kind == LeafKind::Executor
        ],
    ))?;
    if inserted != 1 {
        return Err(CommitError::Storage);
    }
    Ok(())
}

fn storage<T>(result: rusqlite::Result<T>) -> Result<T, CommitError> {
    result.map_err(|_| CommitError::Storage)
}

#[cfg(test)]
mod tests {
    use std::{sync::Barrier, thread};

    use super::*;

    #[test]
    fn sql_cas_advances_once_with_two_connections_at_the_same_epoch() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("metadata.sqlite");
        let first = Connection::open(&path).unwrap();
        first.pragma_update(None, "journal_mode", "WAL").unwrap();
        first.execute_batch(SCHEMA).unwrap();
        let group = GroupId(1).0.to_be_bytes();
        first
            .execute("INSERT INTO groups (id, epoch) VALUES (?1, 0)", [&group])
            .unwrap();
        let second = Connection::open(&path).unwrap();
        let ready = Barrier::new(2);
        let results = thread::scope(|scope| {
            let [first, second] = [first, second].map(|connection| {
                let ready = &ready;
                scope.spawn(move || {
                    let observed = read_epoch(&connection, &group);
                    ready.wait();
                    assert_eq!(observed, Ok(Epoch(0)));
                    compare_and_advance_epoch(&connection, &group, observed.unwrap())
                })
            });
            [first.join().unwrap(), second.join().unwrap()]
        });
        assert_eq!(
            results.iter().filter(|result| result.is_ok()).count(),
            1,
            "{results:?}"
        );
        assert!(results.contains(&Err(CommitError::Conflict { current: Epoch(1) })));
        let readback = Connection::open(&path).unwrap();
        assert_eq!(read_epoch(&readback, &group), Ok(Epoch(1)));
    }
}
