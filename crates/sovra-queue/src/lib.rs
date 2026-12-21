//! Offline queue: one ordered log per group plus one read cursor per device.
//!
//! Rules (docs/adr/0002):
//! - ciphertext is deleted only after every member device has moved past it;
//! - an approved group removal or device deactivation releases that backlog;
//! - application overflow is recorded per recipient and handed off to cold storage;
//! - handshake messages are never evicted by quotas.
//!
//! The queue database is never backed up.

use sovra_protocol::{DeviceId, Envelope, EnvelopeKind, Epoch, GroupId, MessageId, Seq};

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
    /// Devices whose pending copies are assigned to cold storage.
    pub cold_recipients: Vec<DeviceId>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum AppendError {
    NotAMember,
    /// A resend did not append a second row. The outcome contains the
    /// original sequence and remaining cold recipients.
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

/// The dedup record of an earlier append. Records written before the kind and
/// epoch were stored have neither, so they never match a resend.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Recorded {
    pub seq: Seq,
    pub sender: DeviceId,
    pub kind: Option<EnvelopeKind>,
    pub epoch: Option<Epoch>,
}

impl Recorded {
    /// True when `envelope` is a resend of the recorded append.
    pub fn matches(&self, envelope: &Envelope) -> bool {
        self.sender == envelope.sender
            && self.kind == Some(envelope.kind)
            && self.epoch == Some(envelope.epoch)
    }
}

/// What waits for one device in one group.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Backlog {
    pub group: GroupId,
    /// The group head when the backlog was read.
    pub upto: Seq,
    /// A commit is waiting. Without it the device falls behind the group's
    /// epoch and has to rejoin.
    pub handshake: bool,
}

/// Storage-agnostic queue. The caller only registers authenticated, approved
/// membership changes. New devices begin at the head and receive later entries.
pub trait Queue {
    fn add_member(&mut self, group: GroupId, device: DeviceId) -> Result<(), QueueError>;

    /// Release a device's backlog in one group after the MLS remove commit.
    fn remove_member(&mut self, group: GroupId, device: DeviceId) -> Result<(), QueueError>;

    /// Append to the group log and return the sequence and overflow recipients.
    fn append(&mut self, envelope: Envelope) -> Result<AppendOutcome, AppendError>;

    /// Append an accepted commit and apply its membership change in one
    /// transaction: removed devices release their backlog in this group and
    /// added devices start after the commit. A resend returns `Duplicate`
    /// without applying the change twice. Added devices that were
    /// deactivated are skipped.
    fn append_commit(
        &mut self,
        envelope: Envelope,
        add: &[DeviceId],
        remove: &[DeviceId],
    ) -> Result<AppendOutcome, AppendError>;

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

    /// Groups where entries wait for the device.
    fn backlog(&self, device: DeviceId) -> Result<Vec<Backlog>, QueueError>;

    /// Release a device's entries up to `upto` in its place. The device stays
    /// a member and receives everything after `upto`, so a delayed or repeated
    /// call never takes later entries. The caller must first record what the
    /// device loses, so that it is told (AGENTS.md invariant 4).
    fn release_backlog(
        &mut self,
        group: GroupId,
        device: DeviceId,
        upto: Seq,
    ) -> Result<(), QueueError> {
        self.ack(group, device, upto)
    }

    /// Remove a device after the caller has confirmed its deactivation.
    fn deactivate(&mut self, device: DeviceId) -> Result<(), QueueError>;

    /// Sequence numbers of handshake entries after `after`, in order. The
    /// gateway stores only sequencer-accepted commits as handshakes, each one
    /// epoch, so these give the epoch the sequencer had reached at any
    /// position still pending for some device.
    fn handshakes_after(&self, group: GroupId, after: Seq) -> Result<Vec<Seq>, QueueError>;

    /// Look up the dedup record of a message ID without appending. A commit
    /// resend is answered from here before it reaches the sequencer again.
    fn recorded(&self, group: GroupId, id: MessageId) -> Result<Option<Recorded>, QueueError>;
}
