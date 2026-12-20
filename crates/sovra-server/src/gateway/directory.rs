//! Metadata adapters for the gateway: device status from the SQLite device
//! directory and accounts from live passkey sessions.

use sovra_directory_sqlite::SqliteDirectory;
use sovra_gateway::{Account, Accounts, DeviceKey, Devices, Unavailable};
use sovra_ports::server::SessionToken;
use sovra_protocol::DeviceId;
use uuid::Uuid;

use crate::auth::Sessions;

/// Reads the committed device log on every call, so a revocation is seen
/// before the queue cleanup that follows it.
pub struct DirectoryDevices(pub SqliteDirectory);

impl Devices for DirectoryDevices {
    fn active(&mut self, device: DeviceId) -> Result<Option<DeviceKey>, Unavailable> {
        let found = self.0.active_device(device).map_err(|_| Unavailable)?;
        Ok(found.map(|(account, device)| DeviceKey {
            account: Account(account.0),
            signing_key: device.signing_key,
        }))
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
