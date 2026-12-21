//! The SQLite device directory. Callers supply an account from verified authentication.

mod activity;
mod evidence;

use std::collections::BTreeSet;

use rusqlite::{params, Connection, TransactionBehavior};
pub use sovra_directory::DirectoryError;
use sovra_directory::{
    AccountId, Device, DeviceEvent, Directory, Enrollment, FallbackRotation, KeyPackage, LeafError,
    LogPosition, PackageKind, PersonaBootstrap, PersonaId, Requester, Revocation, StoredPackage,
};
use sovra_ports::{Clock, SystemClock};
use sovra_protocol::DeviceId;

pub use activity::{ClearedBacklog, Reminder, Review};

pub const SCHEMA: &str = include_str!("../migrations/004_directory.sql");
pub const ACTIVITY_SCHEMA: &str = include_str!("../migrations/009_device_activity.sql");

/// Other metadata that must change in the same transaction as a device record.
/// An error rolls the whole operation back.
#[derive(Clone, Copy)]
pub struct DeviceHooks {
    /// Optional format constraint after (never instead of) domain signature checks.
    pub validate_leaf: fn(Device, &KeyPackage) -> Result<(), LeafError>,
    pub enrolled: fn(&Connection, DeviceId) -> Result<(), DirectoryError>,
    pub revoked: fn(&Connection, DeviceId) -> Result<(), DirectoryError>,
    /// The device passed its inactivity limit (ADR-0002).
    pub deactivated: fn(&Connection, DeviceId) -> Result<(), DirectoryError>,
}

/// A device that has not been revoked.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum KnownDevice {
    Active(AccountId, Device),
    Deactivated(AccountId, Device),
}

fn no_hook(_: &Connection, _: DeviceId) -> Result<(), DirectoryError> {
    Ok(())
}

pub struct SqliteDirectory {
    connection: Connection,
    hooks: DeviceHooks,
    clock: Box<dyn Clock>,
}

impl SqliteDirectory {
    pub fn new(connection: Connection) -> Result<Self, DirectoryError> {
        let role: i32 =
            sql(connection.pragma_query_value(None, "application_id", |row| row.get(0)))?;
        let version: i32 =
            sql(connection.pragma_query_value(None, "user_version", |row| row.get(0)))?;
        if role != 0x5356_4D44 || version != 9 {
            return Err(DirectoryError);
        }
        sql(connection.pragma_update(None, "foreign_keys", true))?;
        Ok(Self {
            connection,
            hooks: DeviceHooks {
                validate_leaf: |_, _| Ok(()),
                enrolled: no_hook,
                revoked: no_hook,
                deactivated: no_hook,
            },
            clock: Box::new(SystemClock),
        })
    }

    pub fn with_hooks(mut self, hooks: DeviceHooks) -> Self {
        self.hooks = hooks;
        self
    }

    /// Replace the time source for last contact and the 90-day rule.
    pub fn with_clock(mut self, clock: impl Clock + 'static) -> Self {
        self.clock = Box::new(clock);
        self
    }

    pub fn prepare_persona(&self, account: AccountId) -> Result<PersonaBootstrap, DirectoryError> {
        Directory::default().prepare_persona(account)
    }

    pub fn register_first_device(
        &mut self,
        account: AccountId,
        bootstrap: PersonaBootstrap,
        device: Device,
        signature: [u8; 64],
    ) -> Result<(), DirectoryError> {
        let persona = bootstrap.persona();
        let mut directory = Directory::default();
        directory.register_first_device(account, bootstrap, device, signature)?;
        let hooks = self.hooks;
        let now = self.now()?;
        self.write(|db| {
            sql(db.execute(
                "INSERT INTO directory_personas (persona_id, account_id) VALUES (?1, ?2)",
                params![persona.0.to_be_bytes(), account.0.to_be_bytes()],
            ))?;
            add_device(db, persona, device.id)?;
            append_evidence(db, &directory, persona)?;
            activity::record_contact(db, device.id, now)?;
            (hooks.enrolled)(db, device.id)
        })
    }

    pub fn next_log_position(
        &self,
        account: AccountId,
        persona: PersonaId,
    ) -> Result<LogPosition, DirectoryError> {
        let tx = sql(self.connection.unchecked_transaction())?;
        let mut directory = Directory::default();
        load_persona(&tx, &mut directory, persona)?;
        directory.next_log_position(account, persona)
    }

    /// The device's signing key, owning account and status from the latest
    /// committed records, after replaying the persona's signed log. `None` for
    /// an unknown or revoked device.
    pub fn find_device(&self, device: DeviceId) -> Result<Option<KnownDevice>, DirectoryError> {
        let tx = sql(self.connection.unchecked_transaction())?;
        let Some(persona) = activity::persona_of(&tx, device)? else {
            return Ok(None);
        };
        let mut directory = Directory::default();
        load_persona(&tx, &mut directory, persona)?;
        let account = directory.owner(persona).ok_or(DirectoryError)?;
        let active = directory
            .device(persona, device)
            .map(|found| KnownDevice::Active(account, found));
        Ok(active.or_else(|| {
            directory
                .deactivated_device(persona, device)
                .map(|found| KnownDevice::Deactivated(account, found))
        }))
    }

    pub fn device_log(&self, persona: PersonaId) -> Result<Vec<DeviceEvent>, DirectoryError> {
        let tx = sql(self.connection.unchecked_transaction())?;
        let mut directory = Directory::default();
        load_persona(&tx, &mut directory, persona)?;
        Ok(directory.device_log(persona)?.to_vec())
    }

    pub fn enroll_device(
        &mut self,
        account: AccountId,
        persona: PersonaId,
        enrollment: Enrollment,
    ) -> Result<(), DirectoryError> {
        let hooks = self.hooks;
        let now = self.now()?;
        self.write(|db| {
            let mut directory = Directory::default();
            load_persona(db, &mut directory, persona)?;
            directory.enroll_device(account, persona, enrollment)?;
            add_device(db, persona, enrollment.device.id)?;
            append_evidence(db, &directory, persona)?;
            activity::record_contact(db, enrollment.device.id, now)?;
            // The signature covers the current log position, so the approver
            // is online even if it has not opened a gateway connection.
            if let Some(approval) = enrollment.approval {
                activity::record_contact(db, approval.approver_device_id, now)?;
            }
            (hooks.enrolled)(db, enrollment.device.id)
        })
    }

    pub fn revoke_device(
        &mut self,
        account: AccountId,
        persona: PersonaId,
        revocation: Revocation,
    ) -> Result<(), DirectoryError> {
        let hooks = self.hooks;
        let now = self.now()?;
        self.write(|db| {
            let mut directory = Directory::default();
            load_persona(db, &mut directory, persona)?;
            directory.revoke_device(account, persona, revocation)?;
            append_evidence(db, &directory, persona)?;
            activity::record_contact(db, revocation.revoker, now)?;
            activity::close(db, revocation.device, "revoked")?;
            sql(db.execute(
                "UPDATE directory_packages SET payload = NULL, signature = NULL
                 WHERE device_id = ?1 AND payload IS NOT NULL",
                [revocation.device.0.to_be_bytes()],
            ))?;
            (hooks.revoked)(db, revocation.device)
        })
    }

    pub fn upload_key_package(
        &mut self,
        account: AccountId,
        persona: PersonaId,
        device: DeviceId,
        package: KeyPackage,
    ) -> Result<(), DirectoryError> {
        let validate = self.hooks.validate_leaf;
        self.write(|db| {
            let mut directory = Directory::default();
            load_persona(db, &mut directory, persona)?;
            load_packages(db, &mut directory, persona, device, Some(package.id))?;
            directory.upload_key_package(account, persona, device, package.clone())?;
            validate(
                directory.device(persona, device).ok_or(DirectoryError)?,
                &package,
            )?;
            insert_package(db, device, &package)
        })
    }

    pub fn take_key_package(
        &mut self,
        requester: Requester,
        persona: PersonaId,
        device: DeviceId,
    ) -> Result<Option<KeyPackage>, DirectoryError> {
        let validate = self.hooks.validate_leaf;
        self.write(|db| {
            let mut directory = Directory::default();
            load_persona(db, &mut directory, persona)?;
            if requester.persona != persona {
                load_persona(db, &mut directory, requester.persona)?;
            }
            load_packages(db, &mut directory, persona, device, None)?;
            let signer = directory.device(persona, device).ok_or(DirectoryError)?;
            while let Some(package) = directory.take_key_package(requester, persona, device)? {
                match validate(signer, &package) {
                    Ok(()) => {
                        if package.kind == PackageKind::OneTime {
                            consume(db, device, package.id)?;
                        }
                        return Ok(Some(package));
                    }
                    // take pops one-time packages only in this transaction's snapshot.
                    // Preserve the ID and payload: the lifetime may not have begun yet.
                    Err(LeafError::OutsideLifetime) => {
                        if package.kind == PackageKind::LastResort {
                            return Ok(None);
                        }
                    }
                    Err(LeafError::Invalid) => return Err(DirectoryError),
                }
            }
            Ok(None)
        })
    }

    pub fn rotate_fallback(
        &mut self,
        account: AccountId,
        persona: PersonaId,
        rotation: FallbackRotation,
        package: KeyPackage,
    ) -> Result<(), DirectoryError> {
        let validate = self.hooks.validate_leaf;
        let now = self.now()?;
        self.write(|db| {
            let mut directory = Directory::default();
            load_persona(db, &mut directory, persona)?;
            load_packages(
                db,
                &mut directory,
                persona,
                rotation.device,
                Some(package.id),
            )?;
            directory.rotate_fallback(account, persona, rotation, package.clone())?;
            append_evidence(db, &directory, persona)?;
            activity::record_contact(db, rotation.device, now)?;
            validate(
                directory
                    .device(persona, rotation.device)
                    .ok_or(DirectoryError)?,
                &package,
            )?;
            consume(db, rotation.device, rotation.old_id)?;
            insert_package(db, rotation.device, &package)
        })
    }

    fn write<T>(
        &mut self,
        action: impl FnOnce(&Connection) -> Result<T, DirectoryError>,
    ) -> Result<T, DirectoryError> {
        let tx = sql(self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate))?;
        let result = action(&tx)?;
        sql(tx.commit())?;
        Ok(result)
    }
}

fn load_persona(
    db: &Connection,
    directory: &mut Directory,
    persona: PersonaId,
) -> Result<(), DirectoryError> {
    let id = persona.0.to_be_bytes();
    let account: [u8; 16] = sql(db.query_row(
        "SELECT account_id FROM directory_personas WHERE persona_id = ?1",
        [id],
        |row| row.get(0),
    ))?;
    let mut stmt = sql(db.prepare_cached(
        "SELECT log_seq, event FROM directory_events WHERE persona_id = ?1 ORDER BY log_seq",
    ))?;
    let rows = sql(stmt.query_map([id], |row| {
        Ok((row.get::<_, [u8; 8]>(0)?, row.get::<_, Vec<u8>>(1)?))
    }))?;
    let events: Vec<_> = rows
        .map(|row| {
            let (seq, payload) = sql(row)?;
            evidence::decode(u64::from_be_bytes(seq), &payload)
        })
        .collect::<Result<_, _>>()?;
    let expected: BTreeSet<[u8; 16]> = events
        .iter()
        .filter_map(|event| match event {
            DeviceEvent::Enrolled(record) | DeviceEvent::EnrolledV2(record) => {
                Some(record.device.id.0.to_be_bytes())
            }
            _ => None,
        })
        .collect();
    let mut indexes =
        sql(db.prepare_cached("SELECT device_id FROM directory_device_ids WHERE persona_id = ?1"))?;
    let rows = sql(indexes.query_map([id], |row| row.get(0)))?;
    let actual = sql(rows.collect::<Result<BTreeSet<[u8; 16]>, _>>())?;
    if actual != expected {
        return Err(DirectoryError);
    }
    directory.restore_persona(AccountId(u128::from_be_bytes(account)), persona, &events)?;
    for device in activity::deactivated(db, persona)? {
        directory.deactivate_device(persona, device)?;
    }
    Ok(())
}

fn load_packages(
    db: &Connection,
    directory: &mut Directory,
    persona: PersonaId,
    device: DeviceId,
    candidate: Option<u128>,
) -> Result<(), DirectoryError> {
    let mut stmt = sql(db.prepare_cached(
        "SELECT package_id, fallback, payload, signature FROM directory_packages
         WHERE device_id = ?1 AND payload IS NOT NULL
         UNION ALL
         SELECT package_id, fallback, payload, signature FROM directory_packages
         WHERE device_id = ?1 AND package_id = ?2 AND payload IS NULL",
    ))?;
    let rows = sql(stmt.query_map(
        params![device.0.to_be_bytes(), candidate.map(u128::to_be_bytes)],
        |row| {
            let id = u128::from_be_bytes(row.get(0)?);
            let Some(bytes) = row.get::<_, Option<Vec<u8>>>(2)? else {
                return Ok(StoredPackage::Spent(id));
            };
            let kind = if row.get(1)? {
                PackageKind::LastResort
            } else {
                PackageKind::OneTime
            };
            Ok(StoredPackage::Available(KeyPackage {
                id,
                kind,
                bytes,
                signature: row.get(3)?,
            }))
        },
    ))?;
    directory.restore_packages(persona, device, sql(rows.collect::<Result<Vec<_>, _>>())?)
}

fn add_device(db: &Connection, persona: PersonaId, device: DeviceId) -> Result<(), DirectoryError> {
    sql(db.execute(
        "INSERT INTO directory_device_ids (device_id, persona_id) VALUES (?1, ?2)",
        params![device.0.to_be_bytes(), persona.0.to_be_bytes()],
    ))?;
    Ok(())
}

fn append_evidence(
    db: &Connection,
    directory: &Directory,
    persona: PersonaId,
) -> Result<(), DirectoryError> {
    let event = *directory
        .device_log(persona)?
        .last()
        .ok_or(DirectoryError)?;
    let (seq, bytes) = evidence::encode(event)?;
    sql(db.execute(
        "INSERT INTO directory_events (persona_id, log_seq, event) VALUES (?1, ?2, ?3)",
        params![persona.0.to_be_bytes(), seq.to_be_bytes(), bytes],
    ))?;
    Ok(())
}

fn insert_package(
    db: &Connection,
    device: DeviceId,
    package: &KeyPackage,
) -> Result<(), DirectoryError> {
    sql(db.execute(
        "INSERT INTO directory_packages (device_id, package_id, fallback, payload, signature)
         VALUES (?1, ?2, ?3, ?4, ?5)",
        params![
            device.0.to_be_bytes(),
            package.id.to_be_bytes(),
            package.kind == PackageKind::LastResort,
            package.bytes,
            &package.signature[..]
        ],
    ))?;
    Ok(())
}

fn consume(db: &Connection, device: DeviceId, id: u128) -> Result<(), DirectoryError> {
    let changed = sql(db.execute(
        "UPDATE directory_packages SET payload = NULL, signature = NULL
         WHERE device_id = ?1 AND package_id = ?2 AND payload IS NOT NULL",
        params![device.0.to_be_bytes(), id.to_be_bytes()],
    ))?;
    (changed == 1).then_some(()).ok_or(DirectoryError)
}

fn sql<T>(result: rusqlite::Result<T>) -> Result<T, DirectoryError> {
    result.map_err(|_| DirectoryError)
}
