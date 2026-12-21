//! Keeps the sequencer registry and queue in step with the device directory.

use rusqlite::Connection;
use sovra_directory_sqlite::{DeviceHooks, DirectoryError, SqliteDirectory};
use sovra_protocol::DeviceId;
use sovra_queue::{Queue, QueueError};
use sovra_sequencer::{Leaf, LeafKind};
use sovra_sequencer_sqlite::{depart_groups, provision_registered_leaf, retire_registered_leaf};

pub const QUEUE_REVOCATIONS_SCHEMA: &str =
    include_str!("../migrations/metadata/006_queue_revocations.sql");

/// Opens the device directory on the metadata database. Approving a device
/// registers its leaf, and revoking or deactivating it removes the
/// registration, each in the same transaction as the device record.
pub fn open_directory(connection: Connection) -> Result<SqliteDirectory, DirectoryError> {
    Ok(SqliteDirectory::new(connection)?.with_hooks(DeviceHooks {
        validate_leaf: sovra_directory_mls::verify_leaf,
        enrolled: register,
        revoked: retire,
        deactivated: deactivate,
    }))
}

// Devices approved through the directory belong to people. Executor
// enrollment needs its own signed evidence and does not exist yet.
fn register(connection: &Connection, device: DeviceId) -> Result<(), DirectoryError> {
    let leaf = Leaf {
        device,
        kind: LeafKind::Member,
    };
    provision_registered_leaf(connection, leaf).map_err(|_| DirectoryError)
}

fn retire(connection: &Connection, device: DeviceId) -> Result<(), DirectoryError> {
    retire_registered_leaf(connection, device).map_err(|_| DirectoryError)?;
    connection
        .execute(
            "INSERT INTO queue_revocations (device_id) VALUES (?1) ON CONFLICT DO NOTHING",
            [device.0.to_be_bytes()],
        )
        .map_err(|_| DirectoryError)?;
    Ok(())
}

/// No commit exists yet, so the leaves stay recorded as departing until a
/// member removes them from the MLS group.
fn deactivate(connection: &Connection, device: DeviceId) -> Result<(), DirectoryError> {
    retire(connection, device)?;
    depart_groups(connection, device).map_err(|_| DirectoryError)
}

/// Closes revoked and deactivated devices in the queue database.
pub fn apply_queue_revocations(
    metadata: &Connection,
    queue: &mut impl Queue,
) -> Result<(), QueueError> {
    let devices = (|| -> rusqlite::Result<Vec<[u8; 16]>> {
        let mut statement = metadata.prepare(
            "SELECT device_id FROM queue_revocations ORDER BY attempts, device_id LIMIT 32",
        )?;
        let rows = statement.query_map([], |row| row.get(0))?;
        rows.collect()
    })()
    .map_err(|_| QueueError::Unavailable)?;

    let mut result = Ok(());
    for device in devices {
        let statement = match queue.deactivate(DeviceId(u128::from_be_bytes(device))) {
            Ok(()) => "DELETE FROM queue_revocations WHERE device_id = ?1",
            Err(error) => {
                result = Err(error);
                "UPDATE queue_revocations SET attempts = attempts + 1 WHERE device_id = ?1"
            }
        };
        metadata
            .execute(statement, [device])
            .map_err(|_| QueueError::Unavailable)?;
    }
    result
}
