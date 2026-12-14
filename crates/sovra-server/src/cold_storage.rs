use std::{
    fs::{self, DirBuilder, File, OpenOptions},
    io::{self, Write},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::{Path, PathBuf},
};

use sha2::{Digest, Sha256};
use sovra_ports::server::{ColdKey, ColdStorage, PortError};

pub struct LocalColdStorage {
    directory: PathBuf,
}

impl LocalColdStorage {
    pub fn beside_queue(queue: &Path, must_exist: bool) -> io::Result<Self> {
        let mut directory = queue.as_os_str().to_os_string();
        directory.push(".cold");
        let directory = PathBuf::from(directory);
        if !must_exist {
            match DirBuilder::new().mode(0o700).create(&directory) {
                Ok(()) => {}
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
                Err(error) => return Err(error),
            }
        }
        if !fs::symlink_metadata(&directory)?.is_dir() {
            return Err(io::Error::other("cold storage path is not a directory"));
        }
        let parent = directory
            .parent()
            .ok_or_else(|| io::Error::other("cold storage needs a parent directory"))?;
        File::open(parent)?.sync_all()?;
        Ok(Self { directory })
    }

    fn object(&self, key: ColdKey) -> PathBuf {
        self.directory
            .join(format!("{:032x}-{:016x}", key.group.0, key.seq.0))
    }

    fn sync(&self) -> io::Result<()> {
        File::open(&self.directory)?.sync_all()
    }

    fn write_object(&self, object: &Path, ciphertext: &[u8]) -> io::Result<()> {
        let staged = object.with_extension("part");
        remove_if_present(&staged)?;
        match read_object(object) {
            Ok(existing) => return self.confirm_retry(&existing, ciphertext),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&staged)?;
        file.write_all(&Sha256::digest(ciphertext))?;
        file.write_all(ciphertext)?;
        file.sync_all()?;
        match fs::hard_link(&staged, object) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                self.confirm_retry(&read_object(object)?, ciphertext)?;
            }
            Err(error) => return Err(error),
        }
        fs::remove_file(staged)?;
        self.sync()
    }

    fn confirm_retry(&self, existing: &[u8], ciphertext: &[u8]) -> io::Result<()> {
        if existing != ciphertext {
            return Err(io::Error::other("cold storage object conflicts with retry"));
        }
        self.sync()
    }
}

impl ColdStorage for LocalColdStorage {
    fn put_once(&self, key: ColdKey, ciphertext: &[u8]) -> Result<(), PortError> {
        self.write_object(&self.object(key), ciphertext)
            .map_err(storage_error)
    }

    fn get(&self, key: ColdKey) -> Result<Vec<u8>, PortError> {
        read_object(&self.object(key)).map_err(storage_error)
    }

    fn delete(&self, key: ColdKey) -> Result<(), PortError> {
        let object = self.object(key);
        remove_if_present(&object.with_extension("part"))
            .and_then(|()| remove_if_present(&object))
            .and_then(|()| self.sync())
            .map_err(storage_error)
    }
}

fn read_object(path: &Path) -> io::Result<Vec<u8>> {
    let mut object = fs::read(path)?;
    let Some((digest, ciphertext)) = object.split_at_checked(32) else {
        return Err(io::Error::other("cold storage object is incomplete"));
    };
    if &Sha256::digest(ciphertext)[..] != digest {
        return Err(io::Error::other("cold storage checksum mismatch"));
    }
    object.drain(..32);
    Ok(object)
}

fn remove_if_present(path: &Path) -> io::Result<()> {
    match fs::remove_file(path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        result => result,
    }
}

fn storage_error(_: io::Error) -> PortError {
    PortError("cold storage unavailable".into())
}
