use std::{
    fs, io,
    path::{Path, PathBuf},
};

use rusqlite::{Connection, TransactionBehavior};
use sovra_queue_sqlite::SqliteQueue;
use sovra_sequencer::MembershipLimits;
use sovra_sequencer_sqlite::SqliteSequencer;

#[cfg(unix)]
use crate::cold_storage::LocalColdStorage;

const DEFAULT_APPLICATION_QUEUE_QUOTA: u32 = 1_000;

pub struct Databases {
    _sequencer: SqliteSequencer,
    queue: SqliteQueue,
}

impl Databases {
    pub fn maintain_queue(&mut self) {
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

    pub fn open(metadata: &Path, queue: &Path) -> Result<Self, Box<dyn std::error::Error>> {
        let metadata_path = prepare_file(metadata)?;
        let queue_path = prepare_file(queue)?;
        if same_file::is_same_file(&metadata_path, &queue_path)? {
            return Err(io::Error::other("metadata and queue refer to one file").into());
        }

        let mut metadata = Connection::open(metadata_path)?;
        let mut queue = Connection::open(&queue_path)?;
        initialize(
            &mut metadata,
            0x5356_4D44,
            &[
                include_str!("../migrations/metadata/001_init.sql"),
                sovra_sequencer_sqlite::SCHEMA,
                sovra_sequencer_sqlite::REGISTRY_SCHEMA,
            ],
        )?;
        initialize(
            &mut queue,
            0x5356_5155,
            &[
                include_str!("../migrations/queue/001_init.sql"),
                include_str!("../migrations/queue/002_entries.sql"),
                include_str!("../migrations/queue/003_cold_handoff.sql"),
            ],
        )?;
        #[cfg(unix)]
        let queue = {
            let needs_storage: bool = queue.query_row(
                "SELECT EXISTS(SELECT 1 FROM queue_cold WHERE state != 'pending')",
                [],
                |row| row.get(0),
            )?;
            let storage = LocalColdStorage::beside_queue(&queue_path, needs_storage)?;
            SqliteQueue::with_cold_storage(queue, DEFAULT_APPLICATION_QUEUE_QUOTA, storage)?
        };
        #[cfg(not(unix))]
        let queue = SqliteQueue::from_connection(queue, DEFAULT_APPLICATION_QUEUE_QUOTA)?;

        Ok(Self {
            _sequencer: SqliteSequencer::new(metadata, MembershipLimits::default())
                .map_err(|_| io::Error::other("initialize sequencer"))?,
            queue,
        })
    }
}

fn prepare_file(path: &Path) -> io::Result<PathBuf> {
    let path = match path.canonicalize() {
        Ok(path) => path,
        Err(error) if error.kind() == io::ErrorKind::NotFound => path.to_path_buf(),
        Err(error) => return Err(error),
    };
    if path.file_name().is_some_and(|name| {
        ["-wal", "-shm", "-journal"]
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
        assert_eq!(pragma_i64(&meta, "user_version"), 3);
        assert_eq!(pragma_i64(&queue, "user_version"), 3);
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
        assert_eq!(pragma_i64(&meta, "user_version"), 3);
        assert_eq!(pragma_i64(&queue, "user_version"), 3);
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
        assert_eq!(pragma_i64(&queue, "user_version"), 3);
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
        assert_eq!(pragma_i64(&meta, "user_version"), 3);
        assert_eq!(pragma_i64(&queue, "user_version"), 3);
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
        assert_eq!(pragma_i64(&meta, "user_version"), 3);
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
