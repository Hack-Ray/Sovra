//! Gateway domain (docs/gateway.md): binds each connection to one approved
//! device, sends envelopes through the sequencer and queue, and delivers each
//! group log from the device cursor.
//!
//! No IO and no transport types. The server drives connections through
//! `sovra_ports::server::Transport` and serializes every call on one
//! `Gateway`, so the epoch read for a delivery covers every appended entry.
//!
//! Every frame from an authenticated connection first reads the device's
//! latest directory state. A revoked device gets no further deliveries and
//! cannot move a cursor, even before the queue cleanup has run (ADR-0002).

use std::collections::{HashMap, VecDeque};

use ed25519_dalek::{Signature, VerifyingKey};
use sovra_ports::server::{
    ChallengeNonce, DeviceSignature, Frame, Refusal, SendRejection, SessionToken,
};
use sovra_protocol::{DeviceId, Envelope, EnvelopeKind, GroupId, MessageId, Seq};
use sovra_queue::{AppendError, Queue, QueueError};
use sovra_sequencer::{CommitError, MembershipChange, Sequencer};

/// Domain separation for the connection signature (ADR-0005).
pub const CONNECT_CONTEXT: &[u8] = b"sovra/gateway-connect/v1";

/// The bytes a device signs to bind a connection to itself.
pub fn connect_message(nonce: &ChallengeNonce, device: DeviceId) -> Vec<u8> {
    let mut message = Vec::with_capacity(CONNECT_CONTEXT.len() + 48);
    message.extend_from_slice(CONNECT_CONTEXT);
    message.extend_from_slice(&nonce.0);
    message.extend_from_slice(&device.0.to_be_bytes());
    message
}

/// Opaque account identity from a verified passkey session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Account(pub u128);

/// Passkey sessions. They prove the account, never the device.
pub trait Accounts {
    fn account(&self, session: &SessionToken) -> Option<Account>;
}

/// An approved, active device and its directory signing key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeviceKey {
    pub account: Account,
    pub signing_key: [u8; 32],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Unavailable;

/// The device directory as of the latest committed metadata.
pub trait Devices {
    /// `None` for unknown, revoked and deactivated devices.
    fn active(&mut self, device: DeviceId) -> Result<Option<DeviceKey>, Unavailable>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Overflow;

/// The bounded send buffer of one connection.
pub trait Outbox {
    /// Queue a frame for the writer. On `Overflow` the outbox has closed
    /// itself; the client reconnects and resumes from its cursor.
    fn push(&self, frame: Frame) -> Result<(), Overflow>;
    /// Drop queued frames, queue `last` if given, and close.
    fn terminate(&self, last: Option<Frame>);
}

#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// A challenge expires this many seconds after it is issued.
    pub challenge_ttl_secs: u64,
    /// New connections admitted per clock second, across all sources.
    pub connections_per_second: u32,
    /// Deliveries fetched from the queue per refill. The connection's send
    /// buffer must hold a full batch, so only a client that stops reading
    /// overflows it.
    pub batch: usize,
    /// Ciphertext bytes per refill; the first delivery is always sent.
    pub batch_bytes: usize,
    /// Deliveries per group a connection may hold without an
    /// acknowledgement. The server sizes each send buffer from this window,
    /// so deliveries alone never overflow it.
    pub max_unacked: usize,
    /// Ciphertext bytes per group held without an acknowledgement. An empty
    /// window always takes one delivery.
    pub max_unacked_bytes: usize,
    /// A window that stays full while entries wait, without an
    /// acknowledgement for this long, marks a stalled client; its
    /// connection is closed and it resumes from the cursor on reconnect.
    pub stall_secs: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            challenge_ttl_secs: 30,
            connections_per_second: 100,
            batch: 64,
            batch_bytes: 1024 * 1024,
            max_unacked: 256,
            max_unacked_bytes: 4 * 1024 * 1024,
            stall_secs: 60,
        }
    }
}

/// A one-time challenge. Authenticating consumes it, so it cannot be reused.
pub struct Challenge {
    nonce: ChallengeNonce,
    issued_at: u64,
}

impl Challenge {
    pub fn frame(&self) -> Frame {
        Frame::Challenge(self.nonce)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SessionId(u64);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Flow {
    Open,
    Closed,
}

/// Deliveries pushed on this connection for one resumed group.
#[derive(Default)]
struct Window {
    sent: Option<Seq>,
    unacked: VecDeque<(Seq, usize)>,
    unacked_bytes: usize,
    /// Entries are waiting but the window is full.
    blocked: bool,
    blocked_since: Option<u64>,
}

struct Session<O> {
    id: SessionId,
    outbox: O,
    groups: HashMap<GroupId, Window>,
}

/// Commits the sequencer accepted but the queue failed to store, kept in
/// memory so a resend can finish storing them. Lost on restart.
const MAX_UNSTORED: usize = 1_024;

struct Unstored {
    envelope: Envelope,
    add: Vec<DeviceId>,
    remove: Vec<DeviceId>,
}

impl Unstored {
    fn matches(&self, envelope: &Envelope, add: &[DeviceId], remove: &[DeviceId]) -> bool {
        &self.envelope == envelope && self.add == add && self.remove == remove
    }
}

pub struct Gateway<Q, S, D, A, O> {
    queue: Q,
    sequencer: S,
    devices: D,
    accounts: A,
    limits: Limits,
    sessions: HashMap<DeviceId, Session<O>>,
    owners: HashMap<SessionId, DeviceId>,
    unstored: HashMap<(GroupId, MessageId), Unstored>,
    next_session: u64,
    admitted: (u64, u32),
}

impl<Q, S, D, A, O> Gateway<Q, S, D, A, O>
where
    Q: Queue,
    S: Sequencer,
    D: Devices,
    A: Accounts,
    O: Outbox,
{
    pub fn new(queue: Q, sequencer: S, devices: D, accounts: A, limits: Limits) -> Self {
        Self {
            queue,
            sequencer,
            devices,
            accounts,
            limits,
            sessions: HashMap::new(),
            owners: HashMap::new(),
            unstored: HashMap::new(),
            next_session: 0,
            admitted: (0, 0),
        }
    }

    pub fn limits(&self) -> Limits {
        self.limits
    }

    pub fn queue(&mut self) -> &mut Q {
        &mut self.queue
    }

    pub fn sequencer(&mut self) -> &mut S {
        &mut self.sequencer
    }

    pub fn devices(&mut self) -> &mut D {
        &mut self.devices
    }

    pub fn accounts(&mut self) -> &mut A {
        &mut self.accounts
    }

    pub fn is_attached(&self, id: SessionId) -> bool {
        self.owners.contains_key(&id)
    }

    /// Admit a new connection under the per-second cap.
    pub fn admit(&mut self, now: u64) -> bool {
        if self.admitted.0 != now {
            self.admitted = (now, 0);
        }
        if self.admitted.1 >= self.limits.connections_per_second {
            return false;
        }
        self.admitted.1 += 1;
        true
    }

    pub fn challenge(&self, now: u64) -> Result<Challenge, Refusal> {
        let mut nonce = [0; 32];
        getrandom::getrandom(&mut nonce).map_err(|_| Refusal::Unavailable)?;
        Ok(Challenge {
            nonce: ChallengeNonce(nonce),
            issued_at: now,
        })
    }

    /// Bind a connection to a device. Expiry, an unknown or revoked device,
    /// another account's session and a bad signature all return the same
    /// refusal.
    pub fn authenticate(
        &mut self,
        challenge: Challenge,
        answer: Frame,
        outbox: O,
        now: u64,
    ) -> Result<SessionId, Refusal> {
        let Frame::Authenticate {
            session,
            device,
            signature,
        } = answer
        else {
            return Err(Refusal::Unauthorized);
        };
        if now
            >= challenge
                .issued_at
                .saturating_add(self.limits.challenge_ttl_secs)
        {
            return Err(Refusal::Unauthorized);
        }
        let account = self.accounts.account(&session);
        let key = self
            .devices
            .active(device)
            .map_err(|_| Refusal::Unavailable)?;
        let message = connect_message(&challenge.nonce, device);
        let verified = match (account, key) {
            (Some(account), Some(key)) if account == key.account => {
                verify(key.signing_key, &message, signature)
            }
            _ => false,
        };
        if !verified {
            return Err(Refusal::Unauthorized);
        }
        if let Some(previous) = self.sessions.remove(&device) {
            self.owners.remove(&previous.id);
            previous
                .outbox
                .terminate(Some(Frame::Refused(Refusal::Replaced)));
        }
        if outbox.push(Frame::Ready).is_err() {
            return Err(Refusal::Unavailable);
        }
        let id = SessionId(self.next_session);
        self.next_session += 1;
        self.owners.insert(id, device);
        self.sessions.insert(
            device,
            Session {
                id,
                outbox,
                groups: HashMap::new(),
            },
        );
        Ok(id)
    }

    /// Forget a connection that ended.
    pub fn detach(&mut self, id: SessionId) {
        if let Some(device) = self.owners.remove(&id) {
            if let Some(session) = self.sessions.remove(&device) {
                session.outbox.terminate(None);
            }
        }
    }

    /// Close connections whose window has stayed full, with entries
    /// waiting, for `stall_secs`. The driver calls this periodically.
    pub fn sweep(&mut self, now: u64) {
        let stall = self.limits.stall_secs;
        let mut stalled = vec![];
        for (device, session) in &mut self.sessions {
            for window in session.groups.values_mut() {
                if !window.blocked {
                    window.blocked_since = None;
                    continue;
                }
                let since = *window.blocked_since.get_or_insert(now);
                if now.saturating_sub(since) >= stall {
                    stalled.push(*device);
                    break;
                }
            }
        }
        for device in stalled {
            self.drop_session(device);
        }
    }

    /// Close a connection with a refusal, such as after an undecodable frame.
    pub fn refuse(&mut self, id: SessionId, refusal: Refusal) {
        if let Some(&device) = self.owners.get(&id) {
            self.close(device, refusal);
        }
    }

    /// Handle one frame from an authenticated connection.
    pub fn handle(&mut self, id: SessionId, frame: Frame) -> Flow {
        let Some(&device) = self.owners.get(&id) else {
            return Flow::Closed;
        };
        if let Err(refusal) = self.check(device) {
            return self.close(device, refusal);
        }
        match frame {
            Frame::Send(envelope) => self.send(device, envelope),
            Frame::Commit {
                envelope,
                add,
                remove,
            } => self.commit(device, envelope, &add, &remove),
            Frame::Resume { group } => {
                if let Some(session) = self.sessions.get_mut(&device) {
                    session.groups.insert(group, Window::default());
                }
                self.refill(device, group)
            }
            Frame::Ack { group, upto } => self.ack(device, group, upto),
            // A second answer is a replay: the challenge is already spent.
            Frame::Authenticate { .. } => self.close(device, Refusal::Unauthorized),
            _ => self.close(device, Refusal::Invalid),
        }
    }

    fn check(&mut self, device: DeviceId) -> Result<(), Refusal> {
        match self.devices.active(device) {
            Ok(Some(_)) => Ok(()),
            Ok(None) => Err(Refusal::Unauthorized),
            Err(Unavailable) => Err(Refusal::Unavailable),
        }
    }

    fn send(&mut self, device: DeviceId, envelope: Envelope) -> Flow {
        if envelope.sender != device || envelope.kind != EnvelopeKind::Application {
            return self.close(device, Refusal::Invalid);
        }
        let (id, group) = (envelope.id, envelope.group);
        let recipients = match self.sequencer.recipients(group, device) {
            Ok(recipients) => recipients,
            Err(CommitError::Storage) => {
                return self.reject(device, id, SendRejection::Unavailable)
            }
            Err(_) => return self.reject(device, id, SendRejection::NotAMember),
        };
        let seq = match self.queue.append(envelope) {
            Ok(outcome) | Err(AppendError::Duplicate { outcome }) => outcome.seq,
            Err(error) => return self.reject(device, id, rejection(error)),
        };
        let flow = self.reply(device, Frame::Accepted { id, seq });
        self.wake(group, &recipients);
        flow
    }

    fn commit(
        &mut self,
        device: DeviceId,
        envelope: Envelope,
        add: &[DeviceId],
        remove: &[DeviceId],
    ) -> Flow {
        if envelope.sender != device || envelope.kind != EnvelopeKind::Handshake {
            return self.close(device, Refusal::Invalid);
        }
        let (id, group, seen) = (envelope.id, envelope.group, envelope.epoch);
        // A resend whose first answer was lost must not reach the sequencer
        // again: its epoch has already advanced.
        match self.queue.recorded(group, id) {
            Ok(Some(recorded)) if recorded.matches(&envelope) => {
                let flow = self.reply(
                    device,
                    Frame::Accepted {
                        id,
                        seq: recorded.seq,
                    },
                );
                self.wake_members(group, device);
                return flow;
            }
            Ok(Some(_)) => return self.reject(device, id, SendRejection::MessageIdConflict),
            Ok(None) => {}
            Err(_) => return self.reject(device, id, SendRejection::Unavailable),
        }
        let key = (group, id);
        match self.unstored.get(&key) {
            // The sequencer accepted this commit, but storing it failed.
            // Retry the store instead of the epoch check it already passed.
            Some(pending) if pending.matches(&envelope, add, remove) => {}
            Some(_) => return self.reject(device, id, SendRejection::MessageIdConflict),
            None => {
                let change = MembershipChange { add, remove };
                match self.sequencer.accept_commit(group, seen, device, change) {
                    Ok(_) => {}
                    Err(CommitError::Conflict { current }) => {
                        return self.reply(device, Frame::Conflict { id, current })
                    }
                    Err(
                        CommitError::NotAMember
                        | CommitError::UnknownGroup
                        | CommitError::UnregisteredSender,
                    ) => return self.reject(device, id, SendRejection::NotAMember),
                    Err(CommitError::Storage | CommitError::EpochExhausted) => {
                        return self.reject(device, id, SendRejection::Unavailable)
                    }
                    Err(_) => return self.reject(device, id, SendRejection::InvalidCommit),
                }
            }
        }
        // The commit and its membership change are stored together, so an
        // added device never misses what follows and a removed device's
        // backlog is released. Welcome messages travel out of band.
        let seq = match self.queue.append_commit(envelope.clone(), add, remove) {
            Ok(outcome) | Err(AppendError::Duplicate { outcome }) => outcome.seq,
            Err(error) => {
                self.remember_unstored(Unstored {
                    envelope,
                    add: add.to_vec(),
                    remove: remove.to_vec(),
                });
                return self.reject(device, id, rejection(error));
            }
        };
        self.unstored.remove(&key);
        let flow = self.reply(device, Frame::Accepted { id, seq });
        self.wake_members(group, device);
        flow
    }

    fn remember_unstored(&mut self, commit: Unstored) {
        let key = (commit.envelope.group, commit.envelope.id);
        if self.unstored.len() >= MAX_UNSTORED && !self.unstored.contains_key(&key) {
            // Bounded memory: an evicted commit is the same as a restart.
            if let Some(oldest) = self.unstored.keys().next().copied() {
                self.unstored.remove(&oldest);
            }
        }
        self.unstored.insert(key, commit);
    }

    fn ack(&mut self, device: DeviceId, group: GroupId, upto: Seq) -> Flow {
        match self.queue.ack(group, device, upto) {
            Ok(()) => {}
            Err(QueueError::NotAMember) => return self.not_member(device, group),
            Err(QueueError::AckBeyondHead) => return self.close(device, Refusal::Invalid),
            Err(QueueError::DeviceDeactivated) => return self.close(device, Refusal::Unauthorized),
            Err(_) => return self.close(device, Refusal::Unavailable),
        }
        if let Some(window) = self
            .sessions
            .get_mut(&device)
            .and_then(|session| session.groups.get_mut(&group))
        {
            // Any acknowledgement is progress: the stall timer restarts.
            window.blocked_since = None;
            while let Some(&(seq, bytes)) = window.unacked.front() {
                if seq > upto {
                    break;
                }
                window.unacked.pop_front();
                window.unacked_bytes -= bytes;
            }
        }
        self.refill(device, group)
    }

    fn wake_members(&mut self, group: GroupId, sender: DeviceId) {
        let recipients = self.sequencer.recipients(group, sender).unwrap_or_default();
        self.wake(group, &recipients);
    }

    /// Push new entries to online recipients that resumed the group, after
    /// reading each recipient's latest device state.
    fn wake(&mut self, group: GroupId, recipients: &[DeviceId]) {
        for &recipient in recipients {
            let resumed = self
                .sessions
                .get(&recipient)
                .is_some_and(|session| session.groups.contains_key(&group));
            if !resumed {
                continue;
            }
            match self.check(recipient) {
                Ok(()) => {
                    self.refill(recipient, group);
                }
                Err(refusal) => {
                    self.close(recipient, refusal);
                }
            }
        }
    }

    /// Deliver entries after the last one pushed, in log order. Callers have
    /// checked the device's latest state.
    fn refill(&mut self, device: DeviceId, group: GroupId) -> Flow {
        let Self {
            queue,
            sequencer,
            sessions,
            limits,
            ..
        } = self;
        let Some(session) = sessions.get_mut(&device) else {
            return Flow::Closed;
        };
        let Some(window) = session.groups.get_mut(&group) else {
            return Flow::Open;
        };
        window.blocked = false;
        let free = limits.max_unacked.saturating_sub(window.unacked.len());
        if free == 0 || window.unacked_bytes >= limits.max_unacked_bytes {
            // Callers refill on a new entry or an acknowledgement; a full
            // window here means something is waiting.
            window.blocked = true;
            return Flow::Open;
        }
        let room = free.min(limits.batch);
        let limit = window.unacked.len() + room;
        let entries = match queue.pending(group, device, limit) {
            Ok(entries) => entries,
            Err(QueueError::NotAMember) => return self.not_member(device, group),
            Err(QueueError::DeviceDeactivated) => return self.close(device, Refusal::Unauthorized),
            Err(_) => return self.close(device, Refusal::Unavailable),
        };
        let maybe_more = entries.len() == limit;
        let sent = window.sent;
        let fresh: Vec<_> = entries
            .into_iter()
            .filter(|(seq, _)| sent.is_none_or(|sent| *seq > sent))
            .collect();
        if fresh.is_empty() {
            window.blocked_since = None;
            return Flow::Open;
        }
        // All appends are serialized with this read, so the epoch covers
        // every entry up to the queue head.
        let Ok(epoch_bound) = sequencer.epoch(group) else {
            return self.close(device, Refusal::Unavailable);
        };
        let mut batch_bytes = 0_usize;
        for (pushed, (seq, envelope)) in fresh.into_iter().enumerate() {
            let size = envelope.ciphertext.len();
            if pushed > 0 && batch_bytes.saturating_add(size) > limits.batch_bytes {
                break;
            }
            if !window.unacked.is_empty()
                && window.unacked_bytes.saturating_add(size) > limits.max_unacked_bytes
            {
                window.blocked = true;
                break;
            }
            let delivery = Frame::Deliver {
                seq,
                epoch_bound,
                envelope,
            };
            if session.outbox.push(delivery).is_err() {
                return self.drop_session(device);
            }
            batch_bytes += size;
            window.sent = Some(seq);
            window.unacked.push_back((seq, size));
            window.unacked_bytes += size;
        }
        if window.unacked.len() >= limits.max_unacked && maybe_more {
            window.blocked = true;
        }
        if !window.blocked {
            window.blocked_since = None;
        }
        Flow::Open
    }

    fn not_member(&mut self, device: DeviceId, group: GroupId) -> Flow {
        if let Some(session) = self.sessions.get_mut(&device) {
            session.groups.remove(&group);
        }
        self.reply(device, Frame::NotMember { group })
    }

    fn reject(
        &mut self,
        device: DeviceId,
        id: sovra_protocol::MessageId,
        reason: SendRejection,
    ) -> Flow {
        self.reply(device, Frame::Rejected { id, reason })
    }

    fn reply(&mut self, device: DeviceId, frame: Frame) -> Flow {
        let Some(session) = self.sessions.get(&device) else {
            return Flow::Closed;
        };
        match session.outbox.push(frame) {
            Ok(()) => Flow::Open,
            Err(Overflow) => self.drop_session(device),
        }
    }

    /// Close with a refusal. Frames still waiting in the outbox, including
    /// deliveries, are discarded.
    fn close(&mut self, device: DeviceId, refusal: Refusal) -> Flow {
        if let Some(session) = self.sessions.remove(&device) {
            self.owners.remove(&session.id);
            session.outbox.terminate(Some(Frame::Refused(refusal)));
        }
        Flow::Closed
    }

    fn drop_session(&mut self, device: DeviceId) -> Flow {
        if let Some(session) = self.sessions.remove(&device) {
            self.owners.remove(&session.id);
            session.outbox.terminate(None);
        }
        Flow::Closed
    }
}

fn rejection(error: AppendError) -> SendRejection {
    match error {
        AppendError::NotAMember => SendRejection::NotAMember,
        AppendError::MessageIdConflict => SendRejection::MessageIdConflict,
        _ => SendRejection::Unavailable,
    }
}

fn verify(public_key: [u8; 32], message: &[u8], signature: DeviceSignature) -> bool {
    VerifyingKey::from_bytes(&public_key).is_ok_and(|key| {
        key.verify_strict(message, &Signature::from_bytes(&signature.0))
            .is_ok()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn connect_message_binds_context_nonce_and_device() {
        let nonce = ChallengeNonce([7; 32]);
        let message = connect_message(&nonce, DeviceId(1));
        assert!(message.starts_with(CONNECT_CONTEXT));
        assert_eq!(message.len(), CONNECT_CONTEXT.len() + 48);
        assert_ne!(message, connect_message(&nonce, DeviceId(2)));
        assert_ne!(
            message,
            connect_message(&ChallengeNonce([8; 32]), DeviceId(1))
        );
    }
}
