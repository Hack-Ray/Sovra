//! Offline queue: one ordered log per group plus one read cursor per device.
//!
//! Rules (docs/adr/0002):
//! - ciphertext is deleted only after every member device has moved past it;
//! - only device deactivation (90 days offline) clears a device's backlog;
//! - nothing is dropped silently: over quota, application messages spill to
//!   cold storage or the append fails with an explicit error;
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
    Unavailable,
}

impl std::fmt::Display for QueueError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::NotAMember => "device is not a queue member",
            Self::AckBeyondHead => "acknowledgement exceeds the queue head",
            Self::DeviceDeactivated => "device has been deactivated",
            Self::InvalidDatabaseRole => "connection is not for the queue database",
            Self::Unavailable => "queue storage unavailable",
        })
    }
}

impl std::error::Error for QueueError {}

#[derive(Debug, PartialEq, Eq)]
pub enum AppendError {
    /// Recipient quota is full and cold storage is unavailable. The sender
    /// must be told; the message is not silently lost.
    QuotaExceeded {
        device: DeviceId,
    },
    /// The sender is not a member of the group as known to the sequencer.
    NotAMember,
    /// Same message id already appended; safe to treat as success.
    Duplicate {
        seq: Seq,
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

    /// Append to the group log and return its sequence number.
    fn append(&mut self, envelope: Envelope) -> Result<Seq, AppendError>;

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
