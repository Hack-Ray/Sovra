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

#[derive(Debug, PartialEq, Eq)]
pub enum AppendError {
    /// Recipient quota is full and cold storage is unavailable. The sender
    /// must be told; the message is not silently lost.
    QuotaExceeded { device: DeviceId },
    /// The sender is not a member of the group as known to the sequencer.
    NotAMember,
    /// Same message id already appended; safe to treat as success.
    Duplicate { seq: Seq },
}

/// Storage-agnostic queue. Single-node uses SQLite; the sharded version keeps
/// the same contract.
pub trait Queue {
    /// Append to the group log and return its sequence number.
    fn append(&mut self, envelope: Envelope) -> Result<Seq, AppendError>;

    /// Envelopes after the device's cursor, in order, up to `limit`.
    fn pending(&self, group: GroupId, device: DeviceId, limit: usize) -> Vec<(Seq, Envelope)>;

    /// Advance the device's cursor. Entries every device has passed become
    /// eligible for deletion.
    fn ack(&mut self, group: GroupId, device: DeviceId, upto: Seq);

    /// Remove a deactivated device and release everything only it was holding.
    fn deactivate(&mut self, device: DeviceId);
}
