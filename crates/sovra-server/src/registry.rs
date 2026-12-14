//! Keeps the sequencer's leaf registry in step with the device directory.

use rusqlite::Connection;
use sovra_directory_sqlite::{DeviceHooks, DirectoryError, SqliteDirectory};
use sovra_protocol::DeviceId;
use sovra_sequencer::{Leaf, LeafKind};
use sovra_sequencer_sqlite::{provision_registered_leaf, retire_registered_leaf};

/// Opens the device directory on the metadata database. Approving a device
/// registers its leaf and revoking it removes the registration, each in the
/// same transaction as the device record.
pub fn open_directory(connection: Connection) -> Result<SqliteDirectory, DirectoryError> {
    Ok(SqliteDirectory::new(connection)?.with_hooks(DeviceHooks {
        enrolled: register,
        revoked: retire,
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
    retire_registered_leaf(connection, device).map_err(|_| DirectoryError)
}
