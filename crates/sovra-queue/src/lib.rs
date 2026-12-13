//! Offline queue: one ordered log per group plus one read cursor per device.
//!
//! Rules (docs/adr/0002):
//! - ciphertext is deleted only after every member device has moved past it;
//! - an approved group removal or device deactivation releases that backlog;
//! - application overflow is recorded per recipient and handed off to cold storage;
//! - handshake messages are never evicted by quotas.
//!
//! The queue database is never backed up.

use sovra_protocol::{DeviceId, Envelope, GroupId, Seq};

/// Days without contact after which a device is deactivated.
pub const DEACTIVATE_AFTER_DAYS: u32 = 90;

/// Days before deactivation at which other devices are reminded.
pub const REMINDER_DAYS: [u32; 3] = [60, 80, 89];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QueueError {
    NotAMember,
    AckBeyondHead,
    DeviceDeactivated,
    InvalidDatabaseRole,
    InvalidDatabaseVersion,
    Unavailable,
}

impl std::fmt::Display for QueueError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::NotAMember => "device is not a queue member",
            Self::AckBeyondHead => "acknowledgement exceeds the queue head",
            Self::DeviceDeactivated => "device has been deactivated",
            Self::InvalidDatabaseRole => "connection is not for the queue database",
            Self::InvalidDatabaseVersion => "queue database schema is not current",
            Self::Unavailable => "queue storage unavailable",
        })
    }
}

impl std::error::Error for QueueError {}

#[derive(Debug, PartialEq, Eq)]
pub struct AppendOutcome {
    pub seq: Seq,
    /// Devices whose copies require cold storage. Their data stays durable
    /// until delivered or removed from the group.
    pub cold_recipients: Vec<DeviceId>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum AppendError {
    NotAMember,
    /// A resend did not append a second row. The outcome contains the
    /// original sequence and still-outstanding cold storage recipients.
    Duplicate {
        outcome: AppendOutcome,
    },
    MessageIdConflict,
    SequenceExhausted,
    Storage(QueueError),
}

impl From<QueueError> for AppendError {
    fn from(error: QueueError) -> Self {
        Self::Storage(error)
    }
}

/// Storage-agnostic queue. The caller only registers authenticated, approved
/// membership changes. New devices begin at the head and receive later entries.
pub trait Queue {
    fn add_member(&mut self, group: GroupId, device: DeviceId) -> Result<(), QueueError>;

    /// Release a device's backlog in one group after the MLS remove commit.
    fn remove_member(&mut self, group: GroupId, device: DeviceId) -> Result<(), QueueError>;

    /// Append to the group log and return the sequence and overflow recipients.
    fn append(&mut self, envelope: Envelope) -> Result<AppendOutcome, AppendError>;

    /// Envelopes after the device's cursor, in order, up to `limit`.
    fn pending(
        &self,
        group: GroupId,
        device: DeviceId,
        limit: usize,
    ) -> Result<Vec<(Seq, Envelope)>, QueueError>;

    /// Advance the device's cursor after it has received all entries up to
    /// `upto`. The caller must authenticate the acknowledging device.
    fn ack(&mut self, group: GroupId, device: DeviceId, upto: Seq) -> Result<(), QueueError>;

    /// Remove a device after the caller has confirmed its deactivation.
    fn deactivate(&mut self, device: DeviceId) -> Result<(), QueueError>;
}
