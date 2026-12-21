//! Gateway domain (docs/gateway.md): binds each connection to one approved
//! device, sends envelopes through the sequencer and queue, and delivers each
//! group log from the device cursor.
//!
//! No IO and no transport types. The server drives connections through
//! `sovra_ports::server::Transport` and serializes every call on one
//! `Gateway`, so the epoch read for a delivery covers every appended entry.
//!
//! Every frame from an authenticated connection first reads the device's
//! latest directory state. A revoked or deactivated device gets no further
//! deliveries and cannot move a cursor, even before the queue cleanup has run
//! (ADR-0002).

pub mod push;

use std::collections::{HashMap, HashSet, VecDeque};

use ed25519_dalek::{Signature, VerifyingKey};
use sovra_ports::server::{
    ChallengeNonce, DeviceSignature, Frame, Notice, PushCommand, PushSettings, Refusal,
    SendRejection, SessionToken,
};
use sovra_protocol::{DeviceId, Envelope, EnvelopeKind, Epoch, GroupId, MessageId, Seq};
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

/// An approved device's account and directory signing key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeviceKey {
    pub account: Account,
    pub signing_key: [u8; 32],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Unavailable;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceStatus {
    Active(DeviceKey),
    /// Away for 90 days (ADR-0002). The key only proves who is asking; the
    /// device may not send, receive or acknowledge.
    Deactivated(DeviceKey),
}

/// The device directory as of the latest committed metadata.
pub trait Devices {
    /// `None` for unknown and revoked devices.
    fn status(&mut self, device: DeviceId) -> Result<Option<DeviceStatus>, Unavailable>;

    /// Record contact with authenticated devices now. Returns those that were
    /// closed first and are no longer active.
    fn seen(&mut self, devices: &[DeviceId]) -> Result<Vec<DeviceId>, Unavailable>;

    /// Everything the device still has to be told.
    fn notices(&mut self, device: DeviceId) -> Result<Vec<Notice>, Unavailable>;

    /// The device handled a notice. Unknown and settled notices are ignored.
    fn acknowledge(&mut self, device: DeviceId, notice: Notice) -> Result<(), Unavailable>;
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
    /// Deliveries per group per refill, within the connection's window.
    pub batch: usize,
    /// Ciphertext bytes per group per refill; the first delivery is always sent.
    pub batch_bytes: usize,
    /// Deliveries a connection may hold without an acknowledgement, across
    /// all its groups. The server sizes each send buffer from this window,
    /// so deliveries alone never overflow it. Groups share it in turn.
    pub max_unacked: usize,
    /// Ciphertext bytes a connection holds without an acknowledgement,
    /// across all its groups. An empty window always takes one delivery.
    pub max_unacked_bytes: usize,
    /// A window that stays full while entries wait, without an
    /// acknowledgement for this long, marks a stalled client; its
    /// connection is closed and it resumes from the cursor on reconnect.
    pub stall_secs: u64,
    /// Notices a connection may hold without an acknowledgement. The send
    /// buffer has room for them besides deliveries and answers.
    pub max_notices: usize,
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
            max_notices: 16,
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
    /// The queue may hold entries after `sent`.
    stale: bool,
}

/// One connection. The delivery window is shared by all its groups, so the
/// send buffer sized from it never overflows on deliveries.
struct Session<O> {
    id: SessionId,
    outbox: O,
    groups: HashMap<GroupId, Window>,
    /// Resumed groups in round-robin order.
    order: Vec<GroupId>,
    turn: usize,
    unacked: usize,
    unacked_bytes: usize,
    /// Entries are waiting but the window is full.
    blocked: bool,
    blocked_since: Option<u64>,
    /// Notices pushed on this connection, and those not acknowledged yet.
    noticed: HashSet<Notice>,
    unacked_notices: HashSet<Notice>,
}

impl<O> Session<O> {
    fn new(id: SessionId, outbox: O) -> Self {
        Self {
            id,
            outbox,
            groups: HashMap::new(),
            order: Vec::new(),
            turn: 0,
            unacked: 0,
            unacked_bytes: 0,
            blocked: false,
            blocked_since: None,
            noticed: HashSet::new(),
            unacked_notices: HashSet::new(),
        }
    }

    /// Forget a group's window and return its unacknowledged share.
    fn forget(&mut self, group: GroupId) {
        if let Some(window) = self.groups.remove(&group) {
            self.unacked -= window.unacked.len();
            self.unacked_bytes -= window.unacked.iter().map(|(_, size)| size).sum::<usize>();
        }
        self.order.retain(|other| *other != group);
    }
}

/// Deliveries fetched for one group in one fill.
struct Lane {
    group: GroupId,
    entries: VecDeque<(Seq, Epoch, Envelope)>,
    more: bool,
    bytes: usize,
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
    push: Option<Box<dyn PushSettings>>,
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
            push: None,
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

    pub fn set_push_settings(&mut self, settings: Box<dyn PushSettings>) {
        self.push = Some(settings);
    }

    /// A revoked device must never be treated as an offline recipient.
    pub fn push_online(&mut self, device: DeviceId) -> Result<bool, Refusal> {
        self.check(device)?;
        Ok(self.sessions.contains_key(&device))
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
    /// refusal. Only a deactivated device that proved both its session and
    /// its key learns that it was deactivated.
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
        let status = self
            .devices
            .status(device)
            .map_err(|_| Refusal::Unavailable)?;
        let message = connect_message(&challenge.nonce, device);
        let verified = match (account, status) {
            (Some(account), Some(DeviceStatus::Active(key) | DeviceStatus::Deactivated(key)))
                if account == key.account =>
            {
                verify(key.signing_key, &message, signature)
            }
            _ => false,
        };
        if !verified {
            return Err(Refusal::Unauthorized);
        }
        if matches!(status, Some(DeviceStatus::Deactivated(_))) {
            return Err(Refusal::Deactivated);
        }
        // A deactivation that committed since the status was read wins.
        let closed = self
            .devices
            .seen(&[device])
            .map_err(|_| Refusal::Unavailable)?;
        if !closed.is_empty() {
            return Err(self.check(device).err().unwrap_or(Refusal::Unavailable));
        }
        // Read after the contact is recorded: nothing more is cleared from
        // here on. A device that cannot be told what it lost must retry.
        let notices = self
            .devices
            .notices(device)
            .map_err(|_| Refusal::Unavailable)?;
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
        self.sessions.insert(device, Session::new(id, outbox));
        self.push_notices(device, notices);
        Ok(id)
    }

    /// Record contact for every live connection, then push notices that are
    /// new since the last call. A device that stays connected never counts as
    /// away. Returns false if the contact was not recorded; the caller must
    /// not review inactivity then.
    pub fn refresh(&mut self) -> bool {
        let devices: Vec<_> = self.sessions.keys().copied().collect();
        let Ok(closed) = self.devices.seen(&devices) else {
            return false;
        };
        for device in closed {
            let refusal = self.check(device).err().unwrap_or(Refusal::Unavailable);
            self.close(device, refusal);
        }
        for device in devices {
            self.notify(device);
        }
        true
    }

    /// A failed read leaves the notices for the next refresh or connection.
    fn notify(&mut self, device: DeviceId) -> Flow {
        if self.sessions.contains_key(&device) {
            if let Ok(notices) = self.devices.notices(device) {
                return self.push_notices(device, notices);
            }
        }
        Flow::Open
    }

    fn push_notices(&mut self, device: DeviceId, notices: Vec<Notice>) -> Flow {
        let Some(session) = self.sessions.get_mut(&device) else {
            return Flow::Closed;
        };
        // Settled notices are forgotten and no longer hold the window.
        session.noticed.retain(|sent| notices.contains(sent));
        session
            .unacked_notices
            .retain(|sent| notices.contains(sent));
        for notice in notices {
            if session.unacked_notices.len() >= self.limits.max_notices {
                break;
            }
            if !session.noticed.insert(notice) {
                continue;
            }
            session.unacked_notices.insert(notice);
            if session.outbox.push(Frame::Notice(notice)).is_err() {
                return self.drop_session(device);
            }
        }
        Flow::Open
    }

    fn acknowledge(&mut self, device: DeviceId, notice: Notice) -> Flow {
        if self.devices.acknowledge(device, notice).is_err() {
            return self.close(device, Refusal::Unavailable);
        }
        if let Some(session) = self.sessions.get_mut(&device) {
            session.unacked_notices.remove(&notice);
        }
        self.notify(device)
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
            if !session.blocked {
                session.blocked_since = None;
                continue;
            }
            let since = *session.blocked_since.get_or_insert(now);
            if now.saturating_sub(since) >= stall {
                stalled.push(*device);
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
            Frame::Push(command) => {
                let result =
                    self.push.as_ref().ok_or(Refusal::Unavailable).and_then(
                        |settings| match command {
                            PushCommand::FetchReminder => {
                                settings.fetch(device).map(Frame::PushReminder)
                            }
                            PushCommand::AckReminder(id) => {
                                settings.ack(device, id).map(|()| Frame::PushSaved)
                            }
                            _ => settings.apply(device, command).map(|()| Frame::PushSaved),
                        },
                    );
                self.reply(device, result.unwrap_or_else(Frame::Refused))
            }
            Frame::Send(envelope) => self.send(device, envelope),
            Frame::Commit {
                envelope,
                add,
                remove,
            } => self.commit(device, envelope, &add, &remove),
            Frame::Resume { group } => {
                if let Some(session) = self.sessions.get_mut(&device) {
                    session.forget(group);
                    session.order.push(group);
                    let window = Window {
                        stale: true,
                        ..Window::default()
                    };
                    session.groups.insert(group, window);
                }
                self.fill(device)
            }
            Frame::Ack { group, upto } => self.ack(device, group, upto),
            Frame::AckNotice(notice) => self.acknowledge(device, notice),
            // A second answer is a replay: the challenge is already spent.
            Frame::Authenticate { .. } => self.close(device, Refusal::Unauthorized),
            _ => self.close(device, Refusal::Invalid),
        }
    }

    fn check(&mut self, device: DeviceId) -> Result<(), Refusal> {
        match self.devices.status(device) {
            Ok(Some(DeviceStatus::Active(_))) => Ok(()),
            Ok(Some(DeviceStatus::Deactivated(_))) => Err(Refusal::Deactivated),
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
        if let Some(session) = self.sessions.get_mut(&device) {
            // Any acknowledgement is progress: the stall timer restarts.
            session.blocked_since = None;
            if let Some(window) = session.groups.get_mut(&group) {
                while let Some(&(seq, size)) = window.unacked.front() {
                    if seq > upto {
                        break;
                    }
                    window.unacked.pop_front();
                    session.unacked -= 1;
                    session.unacked_bytes -= size;
                }
            }
        }
        self.fill(device)
    }

    fn wake_members(&mut self, group: GroupId, sender: DeviceId) {
        let recipients = self.sequencer.recipients(group, sender).unwrap_or_default();
        self.wake(group, &recipients);
    }

    /// Push new entries to online recipients that resumed the group, after
    /// reading each recipient's latest device state.
    fn wake(&mut self, group: GroupId, recipients: &[DeviceId]) {
        for &recipient in recipients {
            let Some(window) = self
                .sessions
                .get_mut(&recipient)
                .and_then(|session| session.groups.get_mut(&group))
            else {
                continue;
            };
            window.stale = true;
            match self.check(recipient) {
                Ok(()) => {
                    self.fill(recipient);
                }
                Err(refusal) => {
                    self.close(recipient, refusal);
                }
            }
        }
    }

    /// Fill the connection's window from its resumed groups, one delivery per
    /// group per round, each group in log order. Callers have checked the
    /// device's latest state.
    fn fill(&mut self, device: DeviceId) -> Flow {
        let lanes = match self.lanes(device) {
            Ok(lanes) => lanes,
            Err(Some(refusal)) => return self.close(device, refusal),
            Err(None) => return Flow::Closed,
        };
        let Self {
            sessions, limits, ..
        } = self;
        let Some(session) = sessions.get_mut(&device) else {
            return Flow::Closed;
        };
        let mut lanes = lanes;
        let mut overflow = false;
        'rounds: loop {
            let mut pushed = false;
            for lane in &mut lanes {
                let Some((_, _, envelope)) = lane.entries.front() else {
                    continue;
                };
                let size = envelope.ciphertext.len();
                if lane.bytes > 0 && lane.bytes.saturating_add(size) > limits.batch_bytes {
                    lane.more = true;
                    lane.entries.clear();
                    continue;
                }
                let full = session.unacked >= limits.max_unacked
                    || (session.unacked > 0
                        && session.unacked_bytes.saturating_add(size) > limits.max_unacked_bytes);
                if full {
                    session.blocked = true;
                    break 'rounds;
                }
                let (seq, epoch_bound, envelope) = lane.entries.pop_front().expect("front");
                let delivery = Frame::Deliver {
                    seq,
                    epoch_bound,
                    envelope,
                };
                if session.outbox.push(delivery).is_err() {
                    overflow = true;
                    break 'rounds;
                }
                let window = session.groups.get_mut(&lane.group).expect("resumed");
                window.sent = Some(seq);
                window.unacked.push_back((seq, size));
                session.unacked += 1;
                session.unacked_bytes += size;
                lane.bytes += size;
                pushed = true;
            }
            if !pushed {
                break;
            }
        }
        if overflow {
            return self.drop_session(device);
        }
        for lane in &lanes {
            if let Some(window) = session.groups.get_mut(&lane.group) {
                window.stale = lane.more || !lane.entries.is_empty();
            }
        }
        if !session.blocked {
            session.blocked_since = None;
        }
        Flow::Open
    }

    /// Fetch each stale group's next entries with their epoch bounds, in
    /// round-robin order starting after the group served first last time.
    /// `Err(None)` means the connection is gone.
    fn lanes(&mut self, device: DeviceId) -> Result<Vec<Lane>, Option<Refusal>> {
        let mut lanes = Vec::new();
        let mut gone = Vec::new();
        {
            let Self {
                queue,
                sequencer,
                sessions,
                limits,
                unstored,
                ..
            } = self;
            let session = sessions.get_mut(&device).ok_or(None)?;
            session.blocked = false;
            let count = session.order.len();
            if count == 0 {
                return Ok(lanes);
            }
            let free = limits.max_unacked.saturating_sub(session.unacked);
            if free == 0 {
                session.blocked = session.groups.values().any(|window| window.stale);
                return Ok(lanes);
            }
            let want = free.min(limits.batch);
            let start = session.turn % count;
            session.turn = start + 1;
            for index in 0..count {
                let group = session.order[(start + index) % count];
                let window = session.groups.get_mut(&group).expect("ordered");
                if !window.stale {
                    continue;
                }
                let limit = window.unacked.len() + want;
                let entries = match queue.pending(group, device, limit) {
                    Ok(entries) => entries,
                    Err(QueueError::NotAMember) => {
                        gone.push(group);
                        continue;
                    }
                    Err(QueueError::DeviceDeactivated) => return Err(Some(Refusal::Unauthorized)),
                    Err(_) => return Err(Some(Refusal::Unavailable)),
                };
                let more = entries.len() == limit;
                let sent = window.sent;
                let fresh: Vec<_> = entries
                    .into_iter()
                    .filter(|(seq, _)| sent.is_none_or(|sent| *seq > sent))
                    .collect();
                let Some(&(first, _)) = fresh.first() else {
                    window.stale = false;
                    continue;
                };
                let bound = epoch_bounds(&*queue, &mut *sequencer, unstored, group, first)?;
                lanes.push(Lane {
                    group,
                    entries: fresh
                        .into_iter()
                        .map(|(seq, envelope)| (seq, bound(seq), envelope))
                        .collect(),
                    more,
                    bytes: 0,
                });
            }
        }
        for group in gone {
            if let Some(session) = self.sessions.get_mut(&device) {
                session.forget(group);
            }
            if self.reply(device, Frame::NotMember { group }) == Flow::Closed {
                return Err(None);
            }
        }
        Ok(lanes)
    }

    fn not_member(&mut self, device: DeviceId, group: GroupId) -> Flow {
        if let Some(session) = self.sessions.get_mut(&device) {
            session.forget(group);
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

/// The epoch the sequencer had accepted when the group log reached each
/// sequence number at or after `first`: the current epoch minus the commits
/// stored after that position and minus accepted commits not yet stored.
/// Every commit is one epoch, all writes are serialized with this read, and
/// a stored commit stays in the queue while any other device has not
/// acknowledged it. The only commits that can be missing are ones the
/// recipient sent itself, which makes the bound higher, never lower, than
/// the recipient's own epoch requires.
fn epoch_bounds<Q: Queue + ?Sized, S: Sequencer + ?Sized>(
    queue: &Q,
    sequencer: &mut S,
    unstored: &HashMap<(GroupId, MessageId), Unstored>,
    group: GroupId,
    first: Seq,
) -> Result<impl Fn(Seq) -> Epoch, Option<Refusal>> {
    let unavailable = || Some(Refusal::Unavailable);
    let current = sequencer.epoch(group).map_err(|_| unavailable())?;
    let commits = queue
        .handshakes_after(group, Seq(first.0.saturating_sub(1)))
        .map_err(|_| unavailable())?;
    let pending = unstored.keys().filter(|(other, _)| *other == group).count() as u64;
    Ok(move |seq: Seq| {
        let later = commits.iter().filter(|commit| **commit > seq).count() as u64;
        Epoch(current.0.saturating_sub(later + pending))
    })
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
