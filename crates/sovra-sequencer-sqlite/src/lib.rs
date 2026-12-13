use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use sovra_protocol::{DeviceId, Epoch, GroupId};
use sovra_sequencer::{
    CommitError, Leaf, LeafKind, Membership, MembershipChange, MembershipLimits, Sequencer,
};

/// Applied by the server to its metadata database.
pub const SCHEMA: &str = include_str!("../migrations/002_sequencer.sql");
pub const REGISTRY_SCHEMA: &str = include_str!("../migrations/003_registered_leaves.sql");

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
        let next = membership.next_epoch(current, seen, sender)?;
        let add = resolve_registered(&tx, change.add)?;
        membership.with_change(&add, change.remove, self.limits)?;
        // IMMEDIATE serializes roster updates across connections. The SQL CAS
        // is a second check on the epoch read inside that transaction.
        let affected = storage(tx.execute(
            "UPDATE groups SET epoch = epoch + 1 WHERE id = ?1 AND epoch = ?2",
            params![group, current.0 as i64],
        ))?;
        if affected != 1 {
            return Err(CommitError::Conflict {
                current: read_epoch(&tx, &group)?,
            });
        }
        for device in change.remove {
            let affected = storage(tx.execute(
                "DELETE FROM group_leaves WHERE group_id = ?1 AND device_id = ?2",
                params![group, device.0.to_be_bytes()],
            ))?;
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
        let recipients = read_roster(&tx, &group)?.recipients(sender)?;
        storage(tx.commit())?;
        Ok(recipients)
    }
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

fn read_roster(connection: &Connection, group: &[u8; 16]) -> Result<Membership, CommitError> {
    let mut statement = storage(
        connection.prepare("SELECT device_id, executor FROM group_leaves WHERE group_id = ?1"),
    )?;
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
    storage(leaves.collect::<rusqlite::Result<Vec<_>>>()).map(Membership::from_stored)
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
