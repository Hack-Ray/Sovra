//! Metadata adapters for the gateway: device status and notices from the
//! SQLite metadata database, and accounts from live passkey sessions.

use rusqlite::Connection;
use sovra_directory::Device;
use sovra_directory_sqlite::{KnownDevice, SqliteDirectory};
use sovra_gateway::{Account, Accounts, DeviceKey, DeviceStatus, Devices, Unavailable};
use sovra_ports::server::{Notice, SessionToken};
use sovra_protocol::DeviceId;
use sovra_sequencer_sqlite::departing_leaves;
use uuid::Uuid;

use crate::auth::Sessions;

/// Reads the committed device log on every call, so a revocation or
/// deactivation is seen before the queue cleanup that follows it.
pub struct DirectoryDevices {
    directory: SqliteDirectory,
    /// The same metadata database, for the sequencer's departing leaves.
    metadata: Connection,
}

impl DirectoryDevices {
    pub fn new(directory: SqliteDirectory, metadata: Connection) -> Self {
        Self {
            directory,
            metadata,
        }
    }
}

impl Devices for DirectoryDevices {
    fn status(&mut self, device: DeviceId) -> Result<Option<DeviceStatus>, Unavailable> {
        let key = |account: sovra_directory::AccountId, device: Device| DeviceKey {
            account: Account(account.0),
            signing_key: device.signing_key,
        };
        let found = self
            .directory
            .find_device(device)
            .map_err(|_| Unavailable)?;
        Ok(found.map(|known| match known {
            KnownDevice::Active(account, device) => DeviceStatus::Active(key(account, device)),
            KnownDevice::Deactivated(account, device) => {
                DeviceStatus::Deactivated(key(account, device))
            }
        }))
    }

    fn seen(&mut self, devices: &[DeviceId]) -> Result<Vec<DeviceId>, Unavailable> {
        self.directory.seen(devices).map_err(|_| Unavailable)
    }

    /// What the device itself lost comes first.
    fn notices(&mut self, device: DeviceId) -> Result<Vec<Notice>, Unavailable> {
        let cleared = self
            .directory
            .cleared_backlogs(device)
            .map_err(|_| Unavailable)?;
        let reminders = self.directory.reminders(device).map_err(|_| Unavailable)?;
        let departing = departing_leaves(&self.metadata, device).map_err(|_| Unavailable)?;
        let cleared = cleared.into_iter().map(|cleared| Notice::BacklogCleared {
            group: cleared.group,
            upto: cleared.upto,
            rejoin: cleared.rejoin,
        });
        let reminders = reminders
            .into_iter()
            .map(|reminder| Notice::InactiveDevice {
                device: reminder.device,
                day: reminder.day,
                deactivate_at: reminder.deactivate_at,
            });
        let departing = departing
            .into_iter()
            .map(|(group, device)| Notice::RemovalNeeded { group, device });
        Ok(cleared.chain(reminders).chain(departing).collect())
    }

    fn acknowledge(&mut self, device: DeviceId, notice: Notice) -> Result<(), Unavailable> {
        match notice {
            Notice::InactiveDevice {
                device: absent,
                day,
                ..
            } => self.directory.acknowledge_reminder(device, absent, day),
            Notice::BacklogCleared { group, upto, .. } => {
                self.directory.acknowledge_cleared(device, group, upto)
            }
            // Only the Remove commit settles it.
            Notice::RemovalNeeded { .. } => Ok(()),
        }
        .map_err(|_| Unavailable)
    }
}

pub struct PasskeyAccounts(pub Sessions);

impl Accounts for PasskeyAccounts {
    fn account(&self, session: &SessionToken) -> Option<Account> {
        self.0
            .account(Uuid::from_bytes(session.0))
            .map(|account| Account(u128::from_be_bytes(account)))
    }
}
