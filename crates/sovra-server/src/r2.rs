use std::{
    env,
    fmt::Write as _,
    io::Write as _,
    process::{Command, Stdio},
};

use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use sovra_ports::server::{ColdKey, ColdStorage, PortError};

const VARIABLES: [&str; 5] = [
    "SOVRA_R2_ACCOUNT_ID",
    "SOVRA_R2_BUCKET",
    "SOVRA_R2_ACCESS_KEY_ID",
    "SOVRA_R2_SECRET_ACCESS_KEY",
    "SOVRA_R2_OBJECT_KEY",
];

#[derive(Clone)]
pub struct R2Config {
    endpoint: String,
    bucket: String,
    access_key_id: String,
    secret_access_key: String,
    object_key: [u8; 32],
}

impl R2Config {
    pub fn from_env() -> Result<Option<Self>, &'static str> {
        let [account, bucket, access, secret, naming_key] = VARIABLES.map(env::var_os);
        match [account, bucket, access, secret, naming_key] {
            [None, None, None, None, None] => Ok(None),
            [Some(account), Some(bucket), Some(access), Some(secret), Some(naming_key)] => {
                let values = [account, bucket, access, secret, naming_key];
                let [account, bucket, access, secret, naming_key] =
                    values.each_ref().map(|value| value.to_str().unwrap_or(""));
                let config = Self::new(account, bucket, access, secret, naming_key)?;
                check_curl()?;
                Ok(Some(config))
            }
            _ => Err("configure all SOVRA_R2 variables together"),
        }
    }

    pub(super) fn new(
        account: &str,
        bucket: &str,
        access: &str,
        secret: &str,
        naming_key: &str,
    ) -> Result<Self, &'static str> {
        if account.len() != 32 || !account.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("invalid R2 account ID");
        }
        let bucket_character = |byte: u8| byte.is_ascii_lowercase() || byte.is_ascii_digit();
        if !(3..=63).contains(&bucket.len())
            || !bucket
                .as_bytes()
                .first()
                .copied()
                .is_some_and(bucket_character)
            || !bucket
                .as_bytes()
                .last()
                .copied()
                .is_some_and(bucket_character)
            || !bucket
                .bytes()
                .all(|byte| bucket_character(byte) || byte == b'-')
        {
            return Err("invalid R2 bucket");
        }
        let credential_character = |byte: u8| byte.is_ascii_graphic() && byte != b':';
        if access.is_empty()
            || secret.is_empty()
            || !access.bytes().all(credential_character)
            || !secret.bytes().all(credential_character)
        {
            return Err("invalid R2 credentials");
        }
        let object_key = parse_object_key(naming_key).ok_or("invalid R2 object naming key")?;
        Ok(Self {
            endpoint: format!(
                "https://{}.r2.cloudflarestorage.com",
                account.to_ascii_lowercase()
            ),
            bucket: bucket.into(),
            access_key_id: access.into(),
            secret_access_key: secret.into(),
            object_key,
        })
    }

    pub fn binding(&self) -> String {
        let digest = self.hmac(
            b"sovra/r2-binding/v1\0",
            &[self.endpoint.as_bytes(), b"\0", self.bucket.as_bytes()],
        );
        format!("r2:{}", hex(&digest))
    }

    pub fn bind(self, namespace: [u8; 16]) -> R2ColdStorage {
        R2ColdStorage {
            config: self,
            namespace,
        }
    }

    fn hmac(&self, domain: &[u8], fields: &[&[u8]]) -> [u8; 32] {
        let mut mac =
            Hmac::<Sha256>::new_from_slice(&self.object_key).expect("HMAC accepts any key length");
        mac.update(domain);
        for field in fields {
            mac.update(field);
        }
        mac.finalize().into_bytes().into()
    }
}

pub struct R2ColdStorage {
    config: R2Config,
    namespace: [u8; 16],
}

impl R2ColdStorage {
    fn object_name(&self, key: ColdKey) -> String {
        let digest = self.config.hmac(
            b"sovra/r2-object/v1\0",
            &[
                &self.namespace,
                &key.group.0.to_be_bytes(),
                &key.seq.0.to_be_bytes(),
            ],
        );
        format!("v1/{}", hex(&digest))
    }

    fn request(&self, key: ColdKey, operation: Operation<'_>) -> Result<(u16, Vec<u8>), PortError> {
        let url = format!(
            "{}/{}/{}",
            self.config.endpoint,
            self.config.bucket,
            self.object_name(key)
        );
        let mut command = curl_command();
        command
            .env("SOVRA_R2_SIGNING_ID", &self.config.access_key_id)
            .env("SOVRA_R2_SIGNING_KEY", &self.config.secret_access_key)
            .args([
                "--disable",
                "--silent",
                "--noproxy",
                "*",
                "--connect-timeout",
                "5",
                "--max-time",
                "20",
                "--aws-sigv4",
                "aws:amz:auto:s3",
                "--variable",
                "%SOVRA_R2_SIGNING_ID",
                "--variable",
                "%SOVRA_R2_SIGNING_KEY",
                "--expand-user",
                "{{SOVRA_R2_SIGNING_ID}}:{{SOVRA_R2_SIGNING_KEY}}",
                "--write-out",
                "%{http_code}",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());

        let protocol = if cfg!(test) && self.config.endpoint.starts_with("http://127.0.0.1:") {
            "=http"
        } else {
            "=https"
        };
        command.args(["--proto", protocol]);

        let payload = match operation {
            Operation::Get => None,
            Operation::Create(data) => {
                command.args(["--header", "If-None-Match: *"]);
                Some(data)
            }
            Operation::Retire => Some(&[][..]),
        };
        if payload.is_some() {
            command.args([
                "--request",
                "PUT",
                "--header",
                "Content-Type: application/octet-stream",
                "--data-binary",
                "@-",
            ]);
        }
        let mut child = command
            .args(["--url", &url])
            .spawn()
            .map_err(|_| unavailable())?;
        let write_result = match (child.stdin.take(), payload) {
            (Some(mut input), Some(data)) => input.write_all(data),
            _ => Ok(()),
        };
        let mut output = child.wait_with_output().map_err(|_| unavailable())?;
        write_result.map_err(|_| unavailable())?;
        if !output.status.success() || output.stdout.len() < 3 {
            return Err(unavailable());
        }
        let status = output.stdout.split_off(output.stdout.len() - 3);
        let status = std::str::from_utf8(&status)
            .ok()
            .and_then(|value| value.parse().ok())
            .ok_or_else(unavailable)?;
        Ok((status, output.stdout))
    }
}

enum Operation<'a> {
    Get,
    Create(&'a [u8]),
    Retire,
}

impl ColdStorage for R2ColdStorage {
    fn put_once(&self, key: ColdKey, data: &[u8]) -> Result<(), PortError> {
        let mut payload = Sha256::digest(data).to_vec();
        payload.extend_from_slice(data);
        match self.request(key, Operation::Create(&payload))?.0 {
            200 => Ok(()),
            412 if self.get(key)? == data => Ok(()),
            _ => Err(unavailable()),
        }
    }

    fn get(&self, key: ColdKey) -> Result<Vec<u8>, PortError> {
        let (status, mut object) = self.request(key, Operation::Get)?;
        if status != 200 {
            return Err(unavailable());
        }
        let (digest, data) = object.split_at_checked(32).ok_or_else(unavailable)?;
        if &Sha256::digest(data)[..] != digest {
            return Err(unavailable());
        }
        object.drain(..32);
        Ok(object)
    }

    fn delete(&self, key: ColdKey) -> Result<(), PortError> {
        // A marker fences a conditional create still in flight after a timeout.
        match self.request(key, Operation::Retire)?.0 {
            200 => Ok(()),
            _ => Err(unavailable()),
        }
    }
}

fn unavailable() -> PortError {
    PortError("R2 cold storage unavailable".into())
}

fn curl_command() -> Command {
    let mut command = Command::new("curl");
    command.env_clear();
    if let Some(path) = env::var_os("PATH") {
        command.env("PATH", path);
    }
    command
}

fn check_curl() -> Result<(), &'static str> {
    let error = "R2 requires curl 8.3 or later with HTTPS support";
    let output = curl_command()
        .args([
            "--disable",
            "--variable",
            "probe=fixture",
            "--expand-user",
            "{{probe}}:{{probe}}",
            "--aws-sigv4",
            "aws:amz:auto:s3",
            "--version",
        ])
        .stderr(Stdio::null())
        .output()
        .map_err(|_| error)?;
    let supports_https = String::from_utf8_lossy(&output.stdout)
        .lines()
        .find_map(|line| line.strip_prefix("Protocols:"))
        .is_some_and(|protocols| protocols.split_whitespace().any(|name| name == "https"));
    if output.status.success() && supports_https {
        Ok(())
    } else {
        Err(error)
    }
}

fn parse_object_key(value: &str) -> Option<[u8; 32]> {
    if value.len() != 64 || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    let mut key = [0; 32];
    for (index, byte) in key.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&value[index * 2..index * 2 + 2], 16).ok()?;
    }
    Some(key)
}

fn hex(bytes: &[u8]) -> String {
    let mut result = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        write!(&mut result, "{byte:02x}").expect("writing to String succeeds");
    }
    result
}

#[cfg(test)]
mod tests;
