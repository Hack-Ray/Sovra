//! Server-side ports.

use sovra_protocol::{DeviceId, Envelope, GroupId, Seq, TaskId};

/// Something went wrong in an adapter. Adapters must not put ciphertext or
/// plaintext in the message (AGENTS.md invariant 2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortError(pub String);

/// Frames exchanged with a connected device, independent of the wire.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Frame {
    /// Device -> server: send an envelope.
    Send(Envelope),
    /// Device -> server: everything up to `upto` in a group is received.
    Ack {
        group: sovra_protocol::GroupId,
        upto: Seq,
    },
    /// Server -> device: deliver an envelope at its log position.
    Deliver { seq: Seq, envelope: Envelope },
    /// Server -> device: a commit was rejected; resync and retry.
    Conflict { current: sovra_protocol::Epoch },
}

/// One live connection, whatever the transport.
pub trait Connection: Send {
    fn device(&self) -> DeviceId;
    fn recv(
        &mut self,
    ) -> impl std::future::Future<Output = Result<Option<Frame>, PortError>> + Send;
    fn send(
        &mut self,
        frame: Frame,
    ) -> impl std::future::Future<Output = Result<(), PortError>> + Send;
}

/// Accepts authenticated connections. Adapters: WebSocket (phase 1),
/// WebTransport over HTTP/3 (later, with WebSocket fallback).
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
