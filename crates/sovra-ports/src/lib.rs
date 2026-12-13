//! Ports: the extension points of Sovra (docs/adr/0011).
//!
//! Domain crates depend only on these traits; concrete adapters (WebSocket,
//! WebTransport, SQLite, R2, Web Push, GitHub App, Claude Code, ...) live in
//! adapter crates and are wired together only in the binaries (composition
//! root). Adding a capability means adding an adapter, not editing the domain.
//!
//! Rule: a port exists only where a second implementation is planned or a
//! test double is needed. Do not add speculative ports.

pub mod client;
pub mod server;

/// Time source, injectable so time-based rules (90-day deactivation,
/// leases, reminders) are testable.
pub trait Clock: Send + Sync {
    /// Seconds since the Unix epoch.
    fn now_unix(&self) -> u64;
}

/// System clock adapter.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now_unix(&self) -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    }
}

/// Verifies a signature over the exact bytes provided by the directory.
pub trait DeviceSignatureVerifier {
    fn verify(&self, public_key: &[u8; 32], message: &[u8], signature: &[u8; 64]) -> bool;
}
