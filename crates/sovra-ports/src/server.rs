//! Server-side ports.

use sovra_protocol::{DeviceId, Envelope, Epoch, GroupId, MessageId, Seq, TaskId};

/// Something went wrong in an adapter. Adapters must not put ciphertext or
/// plaintext in the message (AGENTS.md invariant 2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortError(pub String);

/// Server-issued, single-use connection challenge. Its bytes never appear in
/// `Debug` output, logs or errors.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ChallengeNonce(pub [u8; 32]);

/// A device's Ed25519 signature over a connection challenge. Redacted in `Debug`.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct DeviceSignature(pub [u8; 64]);

/// Bearer token of a passkey session. Redacted in `Debug`.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct SessionToken(pub [u8; 16]);

macro_rules! redacted_debug {
    ($($name:ident),*) => {$(
        impl std::fmt::Debug for $name {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str(concat!(stringify!($name), "(<redacted>)"))
            }
        }
    )*};
}
redacted_debug!(ChallengeNonce, DeviceSignature, SessionToken);

/// Why the server closes a connection. Every authentication failure maps to
/// `Unauthorized`, so a refusal never tells whether a device exists.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// Failed or missing device challenge, passkey session or device status.
    Unauthorized,
    /// Too many new connections; reconnect with backoff.
    Busy,
    /// A frame the protocol does not allow in this state.
    Invalid,
    /// A newer connection of the same device replaced this one.
    Replaced,
    /// Metadata or queue storage failed; reconnect with backoff.
    Unavailable,
    /// This device was deactivated after 90 days without contact (ADR-0002).
    /// Sent only after its session and signature verified; anyone else gets
    /// `Unauthorized`.
    Deactivated,
}

/// Something a device has to know about besides messages. The server keeps
/// reporting it on new connections until it is settled.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Notice {
    /// Another device of the same persona has been away for `day` days.
    /// Without contact it is deactivated at `deactivate_at` (Unix seconds) or
    /// later. Settled by the acknowledgement or by the device's return.
    InactiveDevice {
        device: DeviceId,
        day: u32,
        deactivate_at: u64,
    },
    /// This device was away for 90 days as its persona's last active device,
    /// so the server released its entries up to `upto`. With `rejoin` a commit
    /// was among them and the device must rejoin the group. Settled by the
    /// acknowledgement.
    BacklogCleared {
        group: GroupId,
        upto: Seq,
        rejoin: bool,
    },
    /// A deactivated device left the group's roster but is still in its MLS
    /// tree. Settled only by a commit that removes it.
    RemovalNeeded { group: GroupId, device: DeviceId },
}

/// Why a sent envelope was not accepted. The connection stays open.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SendRejection {
    NotAMember,
    /// The message ID was used with a different sender, kind or epoch.
    MessageIdConflict,
    /// The commit's membership change was refused by the sequencer.
    InvalidCommit,
    Unavailable,
}

/// Only the authenticated device can change its own push settings.
#[derive(Clone, PartialEq, Eq)]
pub enum PushCommand {
    Subscribe(String),
    Unsubscribe,
    Schedule { at: u64, ciphertext: Vec<u8> },
    FetchReminder,
    AckReminder(u64),
}

redacted_debug!(PushCommand);

#[derive(Clone, PartialEq, Eq)]
pub struct PushReminder {
    pub id: u64,
    pub ciphertext: Vec<u8>,
}

redacted_debug!(PushReminder);

pub trait PushSettings: Send + Sync {
    fn fetch(&self, device: DeviceId) -> Result<Option<PushReminder>, Refusal>;
    fn ack(&self, device: DeviceId, id: u64) -> Result<(), Refusal>;
    fn apply(&self, device: DeviceId, command: PushCommand) -> Result<(), Refusal>;
}

/// Frames exchanged with a connected device, independent of the wire.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Frame {
    /// Device -> server: answer the connection challenge. The passkey session
    /// proves the account; the signature proves the device.
    Authenticate {
        session: SessionToken,
        device: DeviceId,
        signature: DeviceSignature,
    },
    Push(PushCommand),
    PushSaved,
    PushReminder(Option<PushReminder>),
    /// Device -> server: send an application envelope.
    Send(Envelope),
    /// Device -> server: send a commit with its plaintext membership header.
    Commit {
        envelope: Envelope,
        add: Vec<DeviceId>,
        remove: Vec<DeviceId>,
    },
    /// Device -> server: deliver this group's backlog from the cursor, then live.
    Resume {
        group: GroupId,
    },
    /// Device -> server: everything up to `upto` in a group is received.
    Ack {
        group: GroupId,
        upto: Seq,
    },
    /// Device -> server: this notice was received and handled.
    AckNotice(Notice),
    /// Server -> device: sign this challenge with the device key.
    Challenge(ChallengeNonce),
    /// Server -> device: the connection is bound to the device.
    Ready,
    /// Server -> device: the envelope is stored at `seq` (also for a resend).
    Accepted {
        id: MessageId,
        seq: Seq,
    },
    /// Server -> device: the envelope was not stored.
    Rejected {
        id: MessageId,
        reason: SendRejection,
    },
    /// Server -> device: a commit lost the epoch race; resync and retry.
    Conflict {
        id: MessageId,
        current: Epoch,
    },
    /// Server -> device: deliver an envelope at its log position.
    /// `epoch_bound` is the epoch the sequencer had accepted when the group
    /// log reached `seq`: the epoch after every commit at or before `seq`,
    /// none after it. No honest envelope at `seq` claims a newer epoch.
    Deliver {
        seq: Seq,
        epoch_bound: Epoch,
        envelope: Envelope,
    },
    /// Server -> device: the device is not a member of this group's queue.
    NotMember {
        group: GroupId,
    },
    /// Server -> device: see `Notice`.
    Notice(Notice),
    /// Server -> device: the connection is closing.
    Refused(Refusal),
}

/// One live connection, whatever the transport. It is split so that a slow
/// writer never stops the reader.
pub trait Connection: Send + 'static {
    type Inbound: Inbound;
    type Outbound: Outbound;
    fn split(self) -> (Self::Inbound, Self::Outbound);
}

pub trait Inbound: Send + 'static {
    /// The next frame, or `None` after the peer closed. A frame the wire
    /// cannot decode is an error.
    fn recv(
        &mut self,
    ) -> impl std::future::Future<Output = Result<Option<Frame>, PortError>> + Send;
}

pub trait Outbound: Send + 'static {
    fn send(
        &mut self,
        frame: Frame,
    ) -> impl std::future::Future<Output = Result<(), PortError>> + Send;
    fn close(self) -> impl std::future::Future<Output = ()> + Send;
}

/// Accepts connections. Authentication happens over the connection.
/// Adapters: WebSocket. WebTransport over HTTP/3 is deferred (ADR-0013).
pub trait Transport: Send + Sync {
    type Conn: Connection;
    fn accept(&self) -> impl std::future::Future<Output = Result<Self::Conn, PortError>> + Send;
}

/// Identifies the shared ciphertext at an immutable position in a group log.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ColdKey {
    pub group: GroupId,
    pub seq: Seq,
}

/// Where application ciphertext goes when a recipient's quota is full.
/// Adapters must report errors without payloads.
pub trait ColdStorage: Send + Sync {
    /// Confirm a durable write, including a replay with identical bytes.
    /// Return an error if the key already holds different bytes.
    fn put_once(&self, key: ColdKey, ciphertext: &[u8]) -> Result<(), PortError>;

    /// Non-destructive read of the intact ciphertext.
    fn get(&self, key: ColdKey) -> Result<Vec<u8>, PortError>;

    /// Retire the ciphertext. Succeed if it has already been retired.
    fn delete(&self, key: ColdKey) -> Result<(), PortError>;
}

/// Content-free wake-up delivery. Adapters: Web Push (VAPID); native push later.
pub trait PushProvider: Send + Sync {
    /// Must not carry any payload that identifies content or sender.
    fn wake(&self, device: DeviceId) -> Result<(), PortError>;

    fn wake_with_retry(&self, device: DeviceId, _now: u64) -> Result<(), u64> {
        self.wake(device).map_err(|_| 0)
    }
}

/// Lease for one task, granted to one executor at a time (docs/adr/0007).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lease {
    pub task: TaskId,
    pub holder: DeviceId,
    pub expires_at: u64,
}

pub trait LeaseStore: Send + Sync {
    /// Compare-and-set claim: succeeds only if no live lease exists.
    fn claim(
        &self,
        task: TaskId,
        holder: DeviceId,
        ttl_secs: u64,
    ) -> Result<Option<Lease>, PortError>;
    fn heartbeat(&self, lease: &Lease, ttl_secs: u64) -> Result<Option<Lease>, PortError>;
    fn release(&self, lease: &Lease) -> Result<(), PortError>;
}

/// Downlink choice for a single publisher. The relay never receives key material.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VideoLayer {
    Low,
    Medium,
    High,
}

/// Map a requested subscription to the relay's track identifiers.
/// Each subscription includes audio and at most one video encoding.
pub trait MediaRelay {
    type Subscription;
    fn subscribe(&self, publisher: u8, video: Option<VideoLayer>) -> Self::Subscription;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn credentials_are_redacted_in_debug() {
        let frame = Frame::Authenticate {
            session: SessionToken([0x5A; 16]),
            device: DeviceId(7),
            signature: DeviceSignature([0xC3; 64]),
        };
        let debug = format!(
            "{frame:?} {:?}",
            Frame::Challenge(ChallengeNonce([0x7E; 32]))
        );
        for byte in ["90", "195", "126", "5a", "c3", "7e"] {
            assert!(!debug.contains(byte), "{byte} leaked");
        }
        assert!(debug.contains("<redacted>"));
    }
}
