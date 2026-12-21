use std::{
    fs, io,
    path::{Path, PathBuf},
};

use rusqlite::{Connection, TransactionBehavior};
use sovra_directory_sqlite::SqliteDirectory;
use sovra_queue_sqlite::SqliteQueue;
use sovra_sequencer::MembershipLimits;
use sovra_sequencer_sqlite::SqliteSequencer;
use sovra_server::{gateway::directory::DirectoryDevices, lifecycle, registry};

use crate::r2::R2Config;

#[cfg(unix)]
use crate::cold_storage::LocalColdStorage;

const DEFAULT_APPLICATION_QUEUE_QUOTA: u32 = 1_000;
const BUSY_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

pub struct Databases {
    metadata_path: PathBuf,
    directory: SqliteDirectory,
    _sequencer: SqliteSequencer,
    queue_revocations: Connection,
    queue: SqliteQueue,
    queue_path: PathBuf,
    r2: Option<R2Config>,
}

impl Databases {
    pub fn metadata_path(&self) -> &Path {
        &self.metadata_path
    }

    /// Apply the 90-day rule. `maintain_queue` then releases the queue data.
    pub fn review_devices(&mut self) {
        match lifecycle::review_devices(&mut self.directory, &self.queue) {
            Ok(review) => {
                tracing::info!(
                    reminded = review.reminded,
                    deactivated = review.deactivated,
                    cleared = review.clear.len(),
                    "device activity reviewed"
                );
                if review.failed > 0 {
                    tracing::warn!(failed = review.failed, "device activity review incomplete");
                }
            }
            Err(_) => tracing::warn!("device activity review failed"),
        }
    }

    pub fn maintain_queue(&mut self) {
        if registry::apply_queue_revocations(&self.queue_revocations, &mut self.queue).is_err() {
            tracing::warn!("queue revocation cleanup failed");
        }
        if lifecycle::release_cleared_backlogs(&mut self.directory, &mut self.queue).is_err() {
            tracing::warn!("queue backlog release failed");
        }
        if self.queue.expire_dedup().is_err() {
            tracing::warn!("queue dedup maintenance failed");
        }
        for _ in 0..32 {
            match self.queue.maintain_cold_storage() {
                Ok(true) => {}
                Ok(false) => break,
                Err(_) => {
                    tracing::warn!("queue cold storage maintenance failed");
                    break;
                }
            }
        }
    }

    #[cfg(test)]
    fn open(metadata: &Path, queue: &Path) -> Result<Self, Box<dyn std::error::Error>> {
        Self::open_with_r2(metadata, queue, None)
    }

    pub fn open_with_r2(
        metadata: &Path,
        queue: &Path,
        r2: Option<R2Config>,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        let metadata_path = prepare_file(metadata)?;
        let queue_path = prepare_file(queue)?;
        if same_file::is_same_file(&metadata_path, &queue_path)? {
            return Err(io::Error::other("metadata and queue refer to one file").into());
        }

        let mut metadata = Connection::open(&metadata_path)?;
        let mut queue = Connection::open(&queue_path)?;
        initialize(
            &mut metadata,
            0x5356_4D44,
            &[
                include_str!("../migrations/metadata/001_init.sql"),
                sovra_sequencer_sqlite::SCHEMA,
                sovra_sequencer_sqlite::REGISTRY_SCHEMA,
                sovra_directory_sqlite::SCHEMA,
                include_str!("../migrations/metadata/005_passkeys.sql"),
                registry::QUEUE_REVOCATIONS_SCHEMA,
                include_str!("../migrations/metadata/007_multiple_passkeys.sql"),
                sovra_sequencer_sqlite::DEPARTING_SCHEMA,
                sovra_directory_sqlite::ACTIVITY_SCHEMA,
            ],
            None,
        )?;
        let binding = r2
            .as_ref()
            .map_or_else(|| "local".into(), R2Config::binding);
        initialize(
            &mut queue,
            0x5356_5155,
            &[
                include_str!("../migrations/queue/001_init.sql"),
                include_str!("../migrations/queue/002_entries.sql"),
                include_str!("../migrations/queue/003_cold_handoff.sql"),
                include_str!("../migrations/queue/004_cold_binding.sql"),
                include_str!("../migrations/queue/005_push.sql"),
            ],
            Some(&binding),
        )?;
        let queue = open_queue(queue, &queue_path, r2.clone())?;

        Ok(Self {
            directory: registry::open_directory(Connection::open(&metadata_path)?)
                .map_err(|_| io::Error::other("initialize device directory"))?,
            queue_revocations: Connection::open(&metadata_path)?,
            metadata_path,
            _sequencer: SqliteSequencer::new(metadata, MembershipLimits::default())
                .map_err(|_| io::Error::other("initialize sequencer"))?,
            queue,
            queue_path,
            r2,
        })
    }

    /// Separate connections for the gateway, so queue maintenance and cold
    /// uploads do not hold up deliveries.
    pub fn gateway_backend(
        &self,
    ) -> Result<(SqliteQueue, SqliteSequencer, DirectoryDevices), Box<dyn std::error::Error>> {
        let queue = Connection::open(&self.queue_path)?;
        queue.busy_timeout(BUSY_TIMEOUT)?;
        let metadata = || -> rusqlite::Result<Connection> {
            let connection = Connection::open(&self.metadata_path)?;
            connection.busy_timeout(BUSY_TIMEOUT)?;
            Ok(connection)
        };
        let directory = registry::open_directory(metadata()?)
            .map_err(|_| io::Error::other("initialize device directory"))?;
        Ok((
            open_queue(queue, &self.queue_path, self.r2.clone())?,
            SqliteSequencer::new(metadata()?, MembershipLimits::default())
                .map_err(|_| io::Error::other("initialize sequencer"))?,
            DirectoryDevices::new(directory, metadata()?),
        ))
    }
}

fn open_queue(
    queue: Connection,
    queue_path: &Path,
    r2: Option<R2Config>,
) -> Result<SqliteQueue, Box<dyn std::error::Error>> {
    Ok(if let Some(config) = r2 {
        let namespace = queue.query_row(
            "SELECT namespace FROM queue_cold_binding WHERE singleton = 1",
            [],
            |row| row.get::<_, [u8; 16]>(0),
        )?;
        let storage = config.bind(namespace);
        SqliteQueue::with_external_cold_storage(queue, DEFAULT_APPLICATION_QUEUE_QUOTA, storage)?
    } else {
        #[cfg(unix)]
        {
            let needs_storage: bool = queue.query_row(
                "SELECT EXISTS(SELECT 1 FROM queue_cold WHERE state != 'pending')",
                [],
                |row| row.get(0),
            )?;
            let storage = LocalColdStorage::beside_queue(queue_path, needs_storage)?;
            SqliteQueue::with_cold_storage(queue, DEFAULT_APPLICATION_QUEUE_QUOTA, storage)?
        }
        #[cfg(not(unix))]
        {
            let _ = queue_path;
            SqliteQueue::from_connection(queue, DEFAULT_APPLICATION_QUEUE_QUOTA)?
        }
    })
}

fn prepare_file(path: &Path) -> io::Result<PathBuf> {
    let path = match path.canonicalize() {
        Ok(path) => path,
        Err(error) if error.kind() == io::ErrorKind::NotFound => path.to_path_buf(),
        Err(error) => return Err(error),
    };
    if path.file_name().is_some_and(|name| {
        ["-wal", "-shm", "-journal", ".cold.lock"]
            .iter()
            .any(|suffix| name.to_string_lossy().ends_with(suffix))
    }) {
        return Err(io::Error::other("DB filename reserved for SQLite sidecar"));
    }
    match fs::metadata(&path) {
        Ok(metadata) if metadata.is_file() => {}
        Ok(_) => return Err(io::Error::other("DB path is not a regular file")),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&path)?;
        }
        Err(error) => return Err(error),
    }
    path.canonicalize()
}

fn initialize(
    connection: &mut Connection,
    application_id: i32,
    migrations: &[&str],
    cold_binding: Option<&str>,
) -> Result<(), Box<dyn std::error::Error>> {
    let tx = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let id = tx.pragma_query_value(None, "application_id", |row| row.get::<_, i32>(0))?;
    let version = tx.pragma_query_value(None, "user_version", |row| row.get::<_, i32>(0))?;
    match (id, version) {
        (0, 0) => {
            let objects: i64 =
                tx.query_row("SELECT count(*) FROM sqlite_schema", [], |row| row.get(0))?;
            if objects != 0 {
                return Err(io::Error::other("unrecognized SQLite database").into());
            }
        }
        (id, version)
            if id == application_id && (1..=migrations.len() as i32).contains(&version) => {}
        _ => return Err(io::Error::other("unexpected database role or schema version").into()),
    }
    for (index, migration) in migrations.iter().enumerate().skip(version as usize) {
        tx.execute_batch(migration)?;
        tx.pragma_update(None, "user_version", (index + 1) as i32)?;
    }
    if let Some(binding) = cold_binding {
        if version < 4 {
            if version != 0 && binding != "local" {
                return Err(io::Error::other("existing queue uses local cold storage").into());
            }
            tx.execute(
                "INSERT INTO queue_cold_binding (singleton, scope) VALUES (1, ?1)",
                [binding],
            )?;
        }
        let matches: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM queue_cold_binding WHERE singleton = 1 AND scope = ?1)",
            [binding],
            |row| row.get(0),
        )?;
        if !matches {
            return Err(io::Error::other("queue cold storage does not match its binding").into());
        }
    }
    tx.commit()?;

    let mode: String = connection.query_row("PRAGMA journal_mode = WAL", [], |row| row.get(0))?;
    if mode != "wal" {
        return Err(io::Error::other("SQLite did not enable WAL").into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    static NEXT: AtomicUsize = AtomicUsize::new(0);

    /// A fresh, empty directory per test (no tempfile crate needed).
    fn temp_dir() -> PathBuf {
        let n = NEXT.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!("sovra-db-test-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn pragma_i64(path: &Path, name: &str) -> i64 {
        Connection::open(path)
            .unwrap()
            .pragma_query_value(None, name, |row| row.get(0))
            .unwrap()
    }

    fn journal_mode(path: &Path) -> String {
        Connection::open(path)
            .unwrap()
            .pragma_query_value(None, "journal_mode", |row| row.get(0))
            .unwrap()
    }

    #[test]
    fn fresh_files_get_their_own_role_version_and_wal() {
        let dir = temp_dir();
        let (meta, queue) = (dir.join("metadata.db"), dir.join("queue.db"));
        drop(Databases::open(&meta, &queue).unwrap());

        assert_eq!(pragma_i64(&meta, "application_id"), 0x5356_4D44);
        assert_eq!(pragma_i64(&queue, "application_id"), 0x5356_5155);
        assert_eq!(
            pragma_i64(&meta, "user_version"),
            i64::from(sovra_server::METADATA_SCHEMA_VERSION)
        );
        assert_eq!(pragma_i64(&queue, "user_version"), 5);
        assert_eq!(journal_mode(&meta), "wal");
        assert_eq!(journal_mode(&queue), "wal");
    }

    #[test]
    fn queue_schema_is_installed_only_in_the_queue_file() {
        let dir = temp_dir();
        let (meta, queue) = (dir.join("metadata.db"), dir.join("queue.db"));
        drop(Databases::open(&meta, &queue).unwrap());

        for (path, expected) in [(&meta, 0_i64), (&queue, 2)] {
            let tables: i64 = Connection::open(path)
                .unwrap()
                .query_row(
                    "SELECT count(*) FROM sqlite_schema WHERE name IN ('queue_application', 'queue_handshake')",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(tables, expected);
        }
    }

    #[test]
    fn reopening_is_idempotent() {
        let dir = temp_dir();
        let (meta, queue) = (dir.join("metadata.db"), dir.join("queue.db"));
        drop(Databases::open(&meta, &queue).unwrap());
        drop(Databases::open(&meta, &queue).unwrap());
        assert_eq!(
            pragma_i64(&meta, "user_version"),
            i64::from(sovra_server::METADATA_SCHEMA_VERSION)
        );
        assert_eq!(pragma_i64(&queue, "user_version"), 5);
    }

    #[test]
    fn queue_keeps_its_cloud_binding_across_restarts_and_credential_rotation() {
        let dir = temp_dir();
        let (meta, queue) = (dir.join("metadata.db"), dir.join("queue.db"));
        let cloud = |bucket, credential| {
            R2Config::new(
                "abcdef0123456789abcdef0123456789",
                bucket,
                credential,
                "fixture_secret",
                &"ab".repeat(32),
            )
            .unwrap()
        };
        let reopen = |bucket, credential| {
            Databases::open_with_r2(&meta, &queue, Some(cloud(bucket, credential)))
        };
        let read_namespace = |queue: &Path| {
            Connection::open(queue)
                .unwrap()
                .query_row("SELECT namespace FROM queue_cold_binding", [], |row| {
                    row.get::<_, [u8; 16]>(0)
                })
                .unwrap()
        };

        drop(reopen("fixture-bucket", "fixture_one").unwrap());
        let first = read_namespace(&queue);
        drop(reopen("fixture-bucket", "fixture_rotated").unwrap());
        assert_eq!(read_namespace(&queue), first);
        assert!(reopen("wrong-bucket", "fixture_one").is_err());
        assert!(Databases::open(&meta, &queue).is_err());

        let next = dir.join("fresh-queue.db");
        drop(
            Databases::open_with_r2(&meta, &next, Some(cloud("fixture-bucket", "fixture_one")))
                .unwrap(),
        );
        assert_ne!(read_namespace(&next), first);
    }

    #[test]
    fn local_queue_cannot_switch_to_r2_in_place() {
        let dir = temp_dir();
        let (meta, queue) = (dir.join("metadata.db"), dir.join("queue.db"));
        let legacy = Connection::open(&queue).unwrap();
        legacy
            .execute_batch(concat!(
                include_str!("../migrations/queue/001_init.sql"),
                include_str!("../migrations/queue/002_entries.sql"),
                include_str!("../migrations/queue/003_cold_handoff.sql"),
            ))
            .unwrap();
        drop(legacy);
        let cloud = || {
            R2Config::new(
                "abcdef0123456789abcdef0123456789",
                "fixture-bucket",
                "fixture_access",
                "fixture_secret",
                &"ab".repeat(32),
            )
            .unwrap()
        };
        assert!(Databases::open_with_r2(&meta, &queue, Some(cloud())).is_err());
        assert_eq!(pragma_i64(&queue, "user_version"), 3);
        drop(Databases::open(&meta, &queue).unwrap());
        assert_eq!(pragma_i64(&queue, "user_version"), 5);
        assert!(Databases::open_with_r2(&meta, &queue, Some(cloud())).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn cold_only_ciphertext_survives_restart_and_is_removed_after_ack() {
        use sovra_ports::server::{ColdKey, ColdStorage};
        use sovra_protocol::{DeviceId, Envelope, EnvelopeKind, Epoch, GroupId, MessageId};
        use sovra_queue::{Queue, QueueError};

        let dir = temp_dir();
        let (metadata, queue) = (dir.join("metadata.db"), dir.join("queue.db"));
        let cold = dir.join("queue.db.cold");
        let group = GroupId(1);
        let sender = DeviceId(1);
        let recipient = DeviceId(2);
        let envelope = Envelope {
            group,
            sender,
            id: MessageId(1),
            epoch: Epoch(1),
            kind: EnvelopeKind::Application,
            ciphertext: vec![0xAB, 0xCD],
        };

        drop(Databases::open(&metadata, &queue).unwrap());
        let mut writer =
            SqliteQueue::from_connection(Connection::open(&queue).unwrap(), 0).unwrap();
        writer.add_member(group, sender).unwrap();
        writer.add_member(group, recipient).unwrap();
        let outcome = writer.append(envelope.clone()).unwrap();
        assert_eq!(outcome.cold_recipients, [recipient]);
        drop(writer);

        let mut server = Databases::open(&metadata, &queue).unwrap();
        server.maintain_queue();
        assert_eq!(fs::read_dir(&cold).unwrap().count(), 1);
        let db = Connection::open(&queue).unwrap();
        let is_offloaded: bool = db
            .query_row(
                "SELECT ciphertext IS NULL FROM queue_application",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert!(is_offloaded);
        drop(server);

        let unavailable = dir.join("temporarily-unavailable");
        fs::rename(&cold, &unavailable).unwrap();
        assert!(Databases::open(&metadata, &queue).is_err());
        fs::rename(&unavailable, &cold).unwrap();

        let mut server = Databases::open(&metadata, &queue).unwrap();
        let storage = LocalColdStorage::beside_queue(&queue, true).unwrap();
        let key = ColdKey {
            group,
            seq: outcome.seq,
        };
        storage.put_once(key, &envelope.ciphertext).unwrap();
        assert!(storage.put_once(key, b"different").is_err());
        assert_eq!(fs::read_dir(&cold).unwrap().count(), 1);
        let object = fs::read_dir(&cold).unwrap().next().unwrap().unwrap().path();
        let bytes = fs::read(&object).unwrap();
        fs::write(&object, [0; 34]).unwrap();
        assert_eq!(
            server.queue.pending(group, recipient, 1),
            Err(QueueError::Unavailable)
        );
        fs::write(object, bytes).unwrap();
        assert_eq!(
            server.queue.pending(group, recipient, 1).unwrap(),
            [(outcome.seq, envelope)]
        );
        server.queue.ack(group, recipient, outcome.seq).unwrap();
        assert!(server
            .queue
            .pending(group, recipient, 1)
            .unwrap()
            .is_empty());
        server.maintain_queue();
        assert_eq!(fs::read_dir(&cold).unwrap().count(), 0);
        drop(server);
        drop(db);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn legacy_queue_payload_and_dedup_metadata_survive_upgrade_to_current_schema() {
        let dir = temp_dir();
        let (meta, queue) = (dir.join("metadata.db"), dir.join("queue.db"));
        let legacy = Connection::open(&queue).unwrap();
        legacy
            .execute_batch(include_str!("../migrations/queue/001_init.sql"))
            .unwrap();
        let schema = include_str!("../migrations/queue/002_entries.sql");
        legacy
            .execute_batch(schema.split_once("ALTER TABLE").unwrap().0)
            .unwrap();
        legacy
            .execute_batch(
                "INSERT INTO queue_heads VALUES (X'01', 2);
             INSERT INTO queue_message_ids VALUES (X'01', X'11', X'21', 1);
             INSERT INTO queue_message_ids VALUES (X'01', X'12', X'21', 2);
             INSERT INTO queue_application VALUES (X'01', 1, X'11', X'21', X'0102', X'AABB');",
            )
            .unwrap();
        drop(legacy);
        drop(Databases::open(&meta, &queue).unwrap());
        drop(Databases::open(&meta, &queue).unwrap());

        let current = Connection::open(&queue).unwrap();
        assert_eq!(pragma_i64(&queue, "user_version"), 5);
        let pending: (i64, String, bool) = current.query_row(
            "SELECT kind, hex(epoch), completed_at IS NULL FROM queue_message_ids WHERE seq = 1",
            [], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        ).unwrap();
        assert_eq!(pending, (0, "0102".into(), true));
        let retired: bool = current
            .query_row(
                "SELECT kind IS NULL AND epoch IS NULL AND completed_at IS NOT NULL
             FROM queue_message_ids WHERE seq = 2",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert!(retired);
        let ciphertext: Vec<u8> = current
            .query_row(
                "SELECT ciphertext FROM queue_application WHERE seq = 1",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(ciphertext, [0xAA, 0xBB]);
    }

    #[test]
    fn metadata_version_one_upgrades_without_modifying_queue_version() {
        let dir = temp_dir();
        let (meta, queue) = (dir.join("metadata.db"), dir.join("queue.db"));
        let meta_v1 = Connection::open(&meta).unwrap();
        meta_v1
            .execute_batch(include_str!("../migrations/metadata/001_init.sql"))
            .unwrap();
        drop(meta_v1);

        drop(Databases::open(&meta, &queue).unwrap());
        assert_eq!(
            pragma_i64(&meta, "user_version"),
            i64::from(sovra_server::METADATA_SCHEMA_VERSION)
        );
        assert_eq!(pragma_i64(&queue, "user_version"), 5);
        for (path, count) in [(&meta, 3), (&queue, 0)] {
            let objects: i64 = Connection::open(path)
                .unwrap()
                .query_row(
                    "SELECT count(*) FROM sqlite_schema WHERE name IN ('groups', 'group_leaves', 'sequencer_registered_leaves')",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(objects, count);
        }
    }

    #[test]
    fn metadata_version_two_preserves_rosters_without_trusting_old_leaf_kinds() {
        let dir = temp_dir();
        let (meta, queue) = (dir.join("metadata.db"), dir.join("queue.db"));
        let v2 = Connection::open(&meta).unwrap();
        v2.execute_batch(include_str!("../migrations/metadata/001_init.sql"))
            .unwrap();
        v2.execute_batch(sovra_sequencer_sqlite::SCHEMA).unwrap();
        v2.pragma_update(None, "user_version", 2).unwrap();
        v2.execute_batch(
            "INSERT INTO groups VALUES (X'00000000000000000000000000000001', 42);
             INSERT INTO group_leaves VALUES (
                 X'00000000000000000000000000000001',
                 X'00000000000000000000000000000002', 1
             );",
        )
        .unwrap();
        drop(v2);

        drop(Databases::open(&meta, &queue).unwrap());

        let upgraded = Connection::open(&meta).unwrap();
        assert_eq!(
            pragma_i64(&meta, "user_version"),
            i64::from(sovra_server::METADATA_SCHEMA_VERSION)
        );
        let epoch: i64 = upgraded
            .query_row("SELECT epoch FROM groups", [], |row| row.get(0))
            .unwrap();
        assert_eq!(epoch, 42);
        let executor: bool = upgraded
            .query_row("SELECT executor FROM group_leaves", [], |row| row.get(0))
            .unwrap();
        assert!(executor);
        let registered: usize = upgraded
            .query_row(
                "SELECT count(*) FROM sequencer_registered_leaves",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(registered, 0);
    }

    #[test]
    fn metadata_v3_upgrade_preserves_registry_and_leaves_queue_untouched() {
        use sovra_protocol::DeviceId;
        use sovra_sequencer::{Leaf, LeafKind};

        let dir = temp_dir();
        let (meta, queue) = (dir.join("metadata.db"), dir.join("queue.db"));
        drop(Databases::open(&meta, &queue).unwrap());
        let old = dir.join("old-metadata.db");
        let v3 = Connection::open(&old).unwrap();
        v3.execute_batch(include_str!("../migrations/metadata/001_init.sql"))
            .unwrap();
        v3.execute_batch(sovra_sequencer_sqlite::SCHEMA).unwrap();
        v3.execute_batch(sovra_sequencer_sqlite::REGISTRY_SCHEMA)
            .unwrap();
        v3.pragma_update(None, "user_version", 3).unwrap();
        sovra_sequencer_sqlite::provision_registered_leaf(
            &v3,
            Leaf {
                device: DeviceId(7),
                kind: LeafKind::Member,
            },
        )
        .unwrap();
        drop(v3);

        let queue_version = pragma_i64(&queue, "user_version");
        drop(Databases::open(&old, &queue).unwrap());
        assert_eq!(
            pragma_i64(&old, "user_version"),
            i64::from(sovra_server::METADATA_SCHEMA_VERSION)
        );
        assert_eq!(pragma_i64(&queue, "user_version"), queue_version);
        let upgraded = Connection::open(&old).unwrap();
        let passkeys: i64 = upgraded
            .query_row("SELECT count(*) FROM passkey_account", [], |row| row.get(0))
            .unwrap();
        assert_eq!(passkeys, 0);
        let registered: i64 = upgraded
            .query_row(
                "SELECT count(*) FROM sequencer_registered_leaves
                 WHERE device_id = ?1 AND executor = 0",
                [7_u128.to_be_bytes()],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(registered, 1);
    }

    /// A metadata database as version 5 or 6 left it, holding two accounts.
    fn metadata_with_passkeys(path: &Path, version: i32) {
        let old = Connection::open(path).unwrap();
        let mut schema = vec![
            include_str!("../migrations/metadata/001_init.sql"),
            sovra_sequencer_sqlite::SCHEMA,
            sovra_sequencer_sqlite::REGISTRY_SCHEMA,
            sovra_directory_sqlite::SCHEMA,
            include_str!("../migrations/metadata/005_passkeys.sql"),
        ];
        if version == 6 {
            schema.push(registry::QUEUE_REVOCATIONS_SCHEMA);
        }
        for statements in schema {
            old.execute_batch(statements).unwrap();
        }
        old.pragma_update(None, "user_version", version).unwrap();
        for n in [1_u8, 2] {
            old.execute(
                "INSERT INTO passkey_account VALUES (?1, ?2, ?3, ?4)",
                rusqlite::params![[n; 16], [n + 10; 16], [n + 20], format!("{{\"n\":{n}}}")],
            )
            .unwrap();
        }
    }

    type PasskeyRow = ([u8; 16], [u8; 16], Vec<u8>, String);

    fn passkey_rows(path: &Path, from: &str) -> Vec<PasskeyRow> {
        Connection::open(path)
            .unwrap()
            .prepare(&format!(
                "SELECT login_id, account_id, credential_id, credential FROM {from} ORDER BY login_id"
            ))
            .unwrap()
            .query_map([], |row| {
                Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
            })
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap()
    }

    #[test]
    fn passkeys_survive_the_upgrade_to_several_per_account() {
        for version in [5, 6] {
            let dir = tempfile::tempdir().unwrap();
            let meta = dir.path().join("metadata.db");
            let queue = dir.path().join("queue.db");
            drop(Databases::open(&dir.path().join("other-metadata.db"), &queue).unwrap());
            let queue_version = pragma_i64(&queue, "user_version");
            metadata_with_passkeys(&meta, version);
            let before = passkey_rows(&meta, "passkey_account");
            assert_eq!(before.len(), 2);

            drop(Databases::open(&meta, &queue).unwrap());
            drop(Databases::open(&meta, &queue).unwrap());

            assert_eq!(
                pragma_i64(&meta, "user_version"),
                i64::from(sovra_server::METADATA_SCHEMA_VERSION)
            );
            assert_eq!(pragma_i64(&queue, "user_version"), queue_version);
            assert_eq!(
                passkey_rows(
                    &meta,
                    "passkey_account JOIN passkey_credential USING (account_id)"
                ),
                before
            );
            let current = Connection::open(&meta).unwrap();
            let count = |sql: &str| {
                current
                    .query_row(sql, [], |row| row.get::<_, i64>(0))
                    .unwrap()
            };
            assert_eq!(
                count("SELECT count(DISTINCT passkey_id) FROM passkey_credential"),
                2
            );
            assert_eq!(count("SELECT count(created_at) FROM passkey_credential"), 0);
            assert_eq!(count("SELECT count(*) FROM pragma_foreign_key_check"), 0);
            assert_eq!(count("SELECT count(*) FROM queue_revocations"), 0);
            assert_eq!(
                count("SELECT count(*) FROM sqlite_schema WHERE name = 'passkey_account_v6'"),
                0
            );
        }
    }

    #[test]
    fn a_failed_passkey_upgrade_leaves_the_old_version_usable() {
        let dir = tempfile::tempdir().unwrap();
        let meta = dir.path().join("metadata.db");
        let queue = dir.path().join("queue.db");
        metadata_with_passkeys(&meta, 6);
        let before = passkey_rows(&meta, "passkey_account");
        // The index is created after both tables exist and accounts are copied.
        let blocker = Connection::open(&meta).unwrap();
        blocker
            .execute_batch("CREATE TABLE passkey_credential_by_account (x INTEGER)")
            .unwrap();

        assert!(Databases::open(&meta, &queue).is_err());

        assert_eq!(pragma_i64(&meta, "user_version"), 6);
        assert_eq!(passkey_rows(&meta, "passkey_account"), before);
        blocker
            .execute_batch("DROP TABLE passkey_credential_by_account")
            .unwrap();
        drop(Databases::open(&meta, &queue).unwrap());
        assert_eq!(
            passkey_rows(
                &meta,
                "passkey_account JOIN passkey_credential USING (account_id)"
            ),
            before
        );
    }

    #[test]
    fn devices_from_before_the_upgrade_start_counting_at_the_first_review() {
        let dir = tempfile::tempdir().unwrap();
        let meta = dir.path().join("metadata.db");
        let queue = dir.path().join("queue.db");
        let old = Connection::open(&meta).unwrap();
        for schema in [
            include_str!("../migrations/metadata/001_init.sql"),
            sovra_sequencer_sqlite::SCHEMA,
            sovra_sequencer_sqlite::REGISTRY_SCHEMA,
            sovra_directory_sqlite::SCHEMA,
            include_str!("../migrations/metadata/005_passkeys.sql"),
            registry::QUEUE_REVOCATIONS_SCHEMA,
        ] {
            old.execute_batch(schema).unwrap();
        }
        old.pragma_update(None, "user_version", 6).unwrap();
        old.execute_batch(
            "INSERT INTO directory_personas VALUES (randomblob(16), randomblob(16));
             INSERT INTO directory_device_ids
                 SELECT randomblob(16), persona_id FROM directory_personas;",
        )
        .unwrap();
        drop(old);

        let mut db = Databases::open(&meta, &queue).unwrap();
        db.review_devices();
        let fresh: bool = Connection::open(&meta)
            .unwrap()
            .query_row(
                "SELECT state = 'active' AND last_seen_at >= unixepoch() - 60
                 FROM device_activity",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert!(fresh);
    }

    #[test]
    fn metadata_v7_upgrade_preserves_passkeys_and_devices_or_changes_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let meta = dir.path().join("metadata.db");
        let queue = dir.path().join("queue.db");
        metadata_with_passkeys(&meta, 6);
        let old = Connection::open(&meta).unwrap();
        old.execute_batch(include_str!(
            "../migrations/metadata/007_multiple_passkeys.sql"
        ))
        .unwrap();
        old.pragma_update(None, "user_version", 7).unwrap();
        // The queue already has push data and stays at its own version.
        let queue_db = Connection::open(&queue).unwrap();
        for schema in [
            include_str!("../migrations/queue/001_init.sql"),
            include_str!("../migrations/queue/002_entries.sql"),
            include_str!("../migrations/queue/003_cold_handoff.sql"),
            include_str!("../migrations/queue/004_cold_binding.sql"),
            include_str!("../migrations/queue/005_push.sql"),
        ] {
            queue_db.execute_batch(schema).unwrap();
        }
        queue_db
            .execute_batch(
                "INSERT INTO queue_cold_binding (singleton, scope) VALUES (1, 'local');
                 INSERT INTO push_subscription (device, endpoint) VALUES (zeroblob(16), 'x');",
            )
            .unwrap();
        let queue_is_unchanged = || {
            assert_eq!(pragma_i64(&queue, "user_version"), 5);
            let subscriptions: i64 = queue_db
                .query_row("SELECT count(*) FROM push_subscription", [], |row| {
                    row.get(0)
                })
                .unwrap();
            assert_eq!(subscriptions, 1);
        };
        // The first account has a second passkey and owns a persona with two
        // devices; one is in a group, the other awaits queue cleanup.
        old.execute_batch(
            "INSERT INTO passkey_credential
                 SELECT X'63', randomblob(16), account_id, '{\"n\":99}', 1700000000
                 FROM passkey_account ORDER BY login_id LIMIT 1;
             INSERT INTO directory_personas
                 SELECT zeroblob(16), account_id
                 FROM passkey_account ORDER BY login_id LIMIT 1;
             INSERT INTO directory_device_ids VALUES
                 (X'00000000000000000000000000000001', zeroblob(16)),
                 (X'00000000000000000000000000000002', zeroblob(16));
             INSERT INTO directory_events VALUES (zeroblob(16), zeroblob(8), X'01');
             INSERT INTO directory_packages VALUES
                 (X'00000000000000000000000000000001', zeroblob(16), 1, X'02', zeroblob(64));
             INSERT INTO sequencer_registered_leaves VALUES
                 (X'00000000000000000000000000000001', 0);
             INSERT INTO groups VALUES (zeroblob(16), 42);
             INSERT INTO group_leaves VALUES
                 (zeroblob(16), X'00000000000000000000000000000001', 0);
             INSERT INTO queue_revocations (device_id) VALUES
                 (X'00000000000000000000000000000002');",
        )
        .unwrap();
        let contents = || {
            [
                "passkey_account",
                "passkey_credential",
                "directory_personas",
                "directory_device_ids",
                "directory_events",
                "directory_packages",
                "sequencer_registered_leaves",
                "groups",
                "group_leaves",
                "queue_revocations",
            ]
            .map(|table| {
                let mut statement = old
                    .prepare(&format!("SELECT * FROM {table} ORDER BY 1, 2"))
                    .unwrap();
                let columns = statement.column_count();
                let rows = statement
                    .query_map([], |row| {
                        (0..columns)
                            .map(|column| row.get::<_, rusqlite::types::Value>(column))
                            .collect::<Result<Vec<_>, _>>()
                    })
                    .unwrap()
                    .collect::<Result<Vec<_>, _>>()
                    .unwrap();
                assert!(!rows.is_empty(), "{table}");
                (table, rows)
            })
        };
        let count = |sql: &str| old.query_row(sql, [], |row| row.get::<_, i64>(0)).unwrap();
        let before = contents();

        // Version 9 fails after version 8 was applied: both are undone.
        old.execute_batch("CREATE TABLE device_reminders_by_device (x INTEGER)")
            .unwrap();
        assert!(Databases::open(&meta, &queue).is_err());
        assert_eq!(pragma_i64(&meta, "user_version"), 7);
        queue_is_unchanged();
        assert_eq!(
            count(
                "SELECT count(*) FROM sqlite_schema
                 WHERE name IN ('group_departing_leaves', 'device_activity')"
            ),
            0
        );
        assert_eq!(contents(), before);
        old.execute_batch("DROP TABLE device_reminders_by_device")
            .unwrap();

        let mut db = Databases::open(&meta, &queue).unwrap();
        assert_eq!(pragma_i64(&meta, "user_version"), 9);
        queue_is_unchanged();
        assert_eq!(contents(), before);
        assert_eq!(count("SELECT count(*) FROM pragma_foreign_key_check"), 0);
        assert_eq!(count("SELECT count(*) FROM group_departing_leaves"), 0);
        db.review_devices();
        assert_eq!(
            count(
                "SELECT count(*) FROM device_activity
                 WHERE state = 'active' AND last_seen_at >= unixepoch() - 60"
            ),
            2
        );
    }

    #[test]
    fn a_committed_cleanup_is_safe_to_repeat_after_metadata_ack_fails() {
        let dir = tempfile::tempdir().unwrap();
        let meta = dir.path().join("metadata.db");
        let queue = dir.path().join("queue.db");
        let mut db = Databases::open(&meta, &queue).unwrap();
        let metadata = Connection::open(&meta).unwrap();
        metadata
            .execute(
                "INSERT INTO queue_revocations (device_id) VALUES (?1)",
                [1_u128.to_be_bytes()],
            )
            .unwrap();
        metadata
            .execute_batch(
                "CREATE TRIGGER fail_ack BEFORE DELETE ON queue_revocations
                 BEGIN SELECT RAISE(ABORT, 'test acknowledgement failure'); END;",
            )
            .unwrap();

        db.maintain_queue();
        let pending = || {
            metadata
                .query_row("SELECT count(*) FROM queue_revocations", [], |row| {
                    row.get::<_, usize>(0)
                })
                .unwrap()
        };
        assert_eq!(pending(), 1);
        let removed: bool = Connection::open(&queue)
            .unwrap()
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM queue_deactivated WHERE device_id = ?1)",
                [1_u128.to_be_bytes()],
                |row| row.get(0),
            )
            .unwrap();
        assert!(removed);

        drop(db);
        metadata.execute_batch("DROP TRIGGER fail_ack").unwrap();
        Databases::open(&meta, &queue).unwrap().maintain_queue();
        assert_eq!(pending(), 0);
    }

    #[test]
    fn failed_revocations_do_not_block_later_healthy_jobs() {
        let dir = tempfile::tempdir().unwrap();
        let meta = dir.path().join("metadata.db");
        let queue = dir.path().join("queue.db");
        let mut db = Databases::open(&meta, &queue).unwrap();
        let metadata = Connection::open(&meta).unwrap();
        for device in 1_u128..=33 {
            metadata
                .execute(
                    "INSERT INTO queue_revocations (device_id) VALUES (?1)",
                    [device.to_be_bytes()],
                )
                .unwrap();
        }
        let queue_db = Connection::open(&queue).unwrap();
        queue_db
            .execute_batch(
                "CREATE TRIGGER fail_first_batch BEFORE INSERT ON queue_deactivated
             WHEN NEW.device_id < X'00000000000000000000000000000021'
             BEGIN SELECT RAISE(ABORT, 'test cleanup failure'); END;",
            )
            .unwrap();

        db.maintain_queue();
        db.maintain_queue();

        let removed: bool = queue_db
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM queue_deactivated WHERE device_id = ?1)",
                [33_u128.to_be_bytes()],
                |row| row.get(0),
            )
            .unwrap();
        assert!(removed);
        let pending: usize = metadata
            .query_row("SELECT count(*) FROM queue_revocations", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(pending, 32);
    }

    #[test]
    fn same_file_is_rejected_without_migrating_it() {
        let dir = temp_dir();
        let path = dir.join("one.db");
        assert!(Databases::open(&path, &path).is_err());
        assert_eq!(pragma_i64(&path, "application_id"), 0);
        assert_eq!(pragma_i64(&path, "user_version"), 0);
    }

    #[test]
    fn swapped_roles_are_rejected() {
        let dir = temp_dir();
        let (meta, queue) = (dir.join("metadata.db"), dir.join("queue.db"));
        drop(Databases::open(&meta, &queue).unwrap());
        assert!(Databases::open(&queue, &meta).is_err());
    }

    #[test]
    fn sqlite_sidecar_names_are_rejected() {
        let dir = temp_dir();
        for name in ["x.db-wal", "x.db-shm", "x.db-journal"] {
            assert!(
                Databases::open(&dir.join(name), &dir.join("queue.db")).is_err(),
                "{name} should be rejected"
            );
        }
    }

    #[test]
    fn unrelated_sqlite_database_is_rejected() {
        let dir = temp_dir();
        let foreign = dir.join("foreign.db");
        Connection::open(&foreign)
            .unwrap()
            .execute_batch("CREATE TABLE t (x INTEGER);")
            .unwrap();
        assert!(Databases::open(&foreign, &dir.join("queue.db")).is_err());
    }
}
