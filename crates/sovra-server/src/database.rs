use std::{
    fs, io,
    path::{Path, PathBuf},
};

use rusqlite::{Connection, TransactionBehavior};

pub struct Databases {
    _metadata: Connection,
    _queue: Connection,
}

impl Databases {
    pub fn open(metadata: &Path, queue: &Path) -> Result<Self, Box<dyn std::error::Error>> {
        let metadata_path = prepare_file(metadata)?;
        let queue_path = prepare_file(queue)?;
        if same_file::is_same_file(&metadata_path, &queue_path)? {
            return Err(io::Error::other("metadata and queue refer to one file").into());
        }

        let mut metadata = Connection::open(metadata_path)?;
        let mut queue = Connection::open(queue_path)?;
        initialize(
            &mut metadata,
            0x5356_4D44,
            include_str!("../migrations/metadata/001_init.sql"),
        )?;
        initialize(
            &mut queue,
            0x5356_5155,
            include_str!("../migrations/queue/001_init.sql"),
        )?;
        Ok(Self {
            _metadata: metadata,
            _queue: queue,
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
    initial_migration: &str,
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
            tx.execute_batch(initial_migration)?;
        }
        (id, 1) if id == application_id => {}
        _ => return Err(io::Error::other("unexpected database role or schema version").into()),
    }
    tx.commit()?;

    let mode: String = connection.query_row("PRAGMA journal_mode = WAL", [], |row| row.get(0))?;
    if mode != "wal" {
        return Err(io::Error::other("SQLite did not enable WAL").into());
    }
    Ok(())
}
