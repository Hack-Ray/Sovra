//! In-memory adapters for gateway scenarios.

use std::{
    collections::{HashMap, HashSet, VecDeque},
    sync::{Arc, Mutex},
};

use sovra_gateway::{
    Account, Accounts, DeviceKey, DeviceStatus, Devices, Outbox, Overflow, Unavailable,
};
use sovra_ports::server::{
    Connection, Frame, Inbound, Notice, Outbound, PortError, SessionToken, Transport,
};
use sovra_protocol::{DeviceId, Envelope, EnvelopeKind, GroupId, MessageId, Seq};
use sovra_queue::{AppendError, AppendOutcome, Backlog, Queue, QueueError, Recorded};
use tokio::sync::mpsc;

/// The queue contract without cold storage or pruning.
#[derive(Default)]
pub struct MemoryQueue {
    logs: HashMap<GroupId, Vec<(Seq, Envelope)>>,
    cursors: HashMap<(GroupId, DeviceId), Seq>,
    deactivated: HashSet<DeviceId>,
    ids: HashMap<(GroupId, MessageId), Recorded>,
    /// Fail the next commit store, as a storage error would.
    pub fail_next_commit: bool,
}

impl MemoryQueue {
    fn head(&self, group: GroupId) -> Seq {
        self.logs
            .get(&group)
            .and_then(|log| log.last())
            .map_or(Seq(0), |(seq, _)| *seq)
    }

    pub fn cursor(&self, group: GroupId, device: DeviceId) -> Option<Seq> {
        self.cursors.get(&(group, device)).copied()
    }

    pub fn is_member(&self, group: GroupId, device: DeviceId) -> bool {
        self.cursors.contains_key(&(group, device))
    }

    pub fn len(&self, group: GroupId) -> usize {
        self.logs.get(&group).map_or(0, Vec::len)
    }
}

impl Queue for MemoryQueue {
    fn add_member(&mut self, group: GroupId, device: DeviceId) -> Result<(), QueueError> {
        if self.deactivated.contains(&device) {
            return Err(QueueError::DeviceDeactivated);
        }
        let head = self.head(group);
        self.cursors.entry((group, device)).or_insert(head);
        Ok(())
    }

    fn remove_member(&mut self, group: GroupId, device: DeviceId) -> Result<(), QueueError> {
        self.cursors.remove(&(group, device));
        Ok(())
    }

    fn append(&mut self, envelope: Envelope) -> Result<AppendOutcome, AppendError> {
        if !self
            .cursors
            .contains_key(&(envelope.group, envelope.sender))
        {
            return Err(AppendError::NotAMember);
        }
        if let Some(recorded) = self.ids.get(&(envelope.group, envelope.id)) {
            return if recorded.matches(&envelope) {
                Err(AppendError::Duplicate {
                    outcome: AppendOutcome {
                        seq: recorded.seq,
                        cold_recipients: vec![],
                    },
                })
            } else {
                Err(AppendError::MessageIdConflict)
            };
        }
        let seq = Seq(self.head(envelope.group).0 + 1);
        self.ids.insert(
            (envelope.group, envelope.id),
            Recorded {
                seq,
                sender: envelope.sender,
                kind: Some(envelope.kind),
                epoch: Some(envelope.epoch),
            },
        );
        self.logs
            .entry(envelope.group)
            .or_default()
            .push((seq, envelope));
        Ok(AppendOutcome {
            seq,
            cold_recipients: vec![],
        })
    }

    fn append_commit(
        &mut self,
        envelope: Envelope,
        add: &[DeviceId],
        remove: &[DeviceId],
    ) -> Result<AppendOutcome, AppendError> {
        if std::mem::take(&mut self.fail_next_commit) {
            return Err(AppendError::Storage(QueueError::Unavailable));
        }
        let group = envelope.group;
        // One transaction: nothing below can fail after the append.
        let outcome = self.append(envelope)?;
        for device in remove {
            self.cursors.remove(&(group, *device));
        }
        for device in add {
            if !self.deactivated.contains(device) {
                self.cursors.entry((group, *device)).or_insert(outcome.seq);
            }
        }
        Ok(outcome)
    }

    fn pending(
        &self,
        group: GroupId,
        device: DeviceId,
        limit: usize,
    ) -> Result<Vec<(Seq, Envelope)>, QueueError> {
        let cursor = self.cursor(group, device).ok_or(QueueError::NotAMember)?;
        Ok(self
            .logs
            .get(&group)
            .into_iter()
            .flatten()
            .filter(|(seq, envelope)| *seq > cursor && envelope.sender != device)
            .take(limit)
            .cloned()
            .collect())
    }

    fn ack(&mut self, group: GroupId, device: DeviceId, upto: Seq) -> Result<(), QueueError> {
        let head = self.head(group);
        let cursor = self
            .cursors
            .get_mut(&(group, device))
            .ok_or(QueueError::NotAMember)?;
        if upto > head {
            return Err(QueueError::AckBeyondHead);
        }
        *cursor = (*cursor).max(upto);
        Ok(())
    }

    fn backlog(&self, device: DeviceId) -> Result<Vec<Backlog>, QueueError> {
        let mut groups: Vec<_> = self
            .cursors
            .keys()
            .filter(|(_, member)| *member == device)
            .map(|(group, _)| *group)
            .collect();
        groups.sort_unstable();
        let mut backlog = vec![];
        for group in groups {
            let pending = self.pending(group, device, usize::MAX)?;
            if !pending.is_empty() {
                backlog.push(Backlog {
                    group,
                    upto: self.head(group),
                    handshake: pending
                        .iter()
                        .any(|(_, envelope)| envelope.kind == EnvelopeKind::Handshake),
                });
            }
        }
        Ok(backlog)
    }

    fn deactivate(&mut self, device: DeviceId) -> Result<(), QueueError> {
        self.deactivated.insert(device);
        self.cursors.retain(|(_, member), _| *member != device);
        Ok(())
    }

    fn handshakes_after(&self, group: GroupId, after: Seq) -> Result<Vec<Seq>, QueueError> {
        Ok(self
            .logs
            .get(&group)
            .into_iter()
            .flatten()
            .filter(|(seq, envelope)| *seq > after && envelope.kind == EnvelopeKind::Handshake)
            .map(|(seq, _)| *seq)
            .collect())
    }

    fn recorded(&self, group: GroupId, id: MessageId) -> Result<Option<Recorded>, QueueError> {
        Ok(self.ids.get(&(group, id)).copied())
    }
}

#[derive(Default)]
pub struct FakeDevices {
    devices: HashMap<DeviceId, (DeviceKey, bool)>,
}

impl FakeDevices {
    pub fn approve(&mut self, device: DeviceId, key: DeviceKey) {
        self.devices.insert(device, (key, true));
    }

    pub fn revoke(&mut self, device: DeviceId) {
        if let Some((_, active)) = self.devices.get_mut(&device) {
            *active = false;
        }
    }
}

impl Devices for FakeDevices {
    fn status(&mut self, device: DeviceId) -> Result<Option<DeviceStatus>, Unavailable> {
        Ok(self
            .devices
            .get(&device)
            .filter(|(_, active)| *active)
            .map(|(key, _)| DeviceStatus::Active(*key)))
    }

    // The 90-day rule runs against the real directory in
    // features/device_deactivation.feature.
    fn seen(&mut self, _: &[DeviceId]) -> Result<Vec<DeviceId>, Unavailable> {
        Ok(vec![])
    }

    fn notices(&mut self, _: DeviceId) -> Result<Vec<Notice>, Unavailable> {
        Ok(vec![])
    }

    fn acknowledge(&mut self, _: DeviceId, _: Notice) -> Result<(), Unavailable> {
        Ok(())
    }
}

#[derive(Default)]
pub struct FakeAccounts {
    sessions: HashMap<[u8; 16], Account>,
}

impl FakeAccounts {
    pub fn sign_in(&mut self, token: SessionToken, account: Account) {
        self.sessions.insert(token.0, account);
    }
}

impl Accounts for FakeAccounts {
    fn account(&self, session: &SessionToken) -> Option<Account> {
        self.sessions.get(&session.0).copied()
    }
}

/// What a client on one connection has read, plus frames still waiting in
/// the server's send buffer while the client is not reading.
#[derive(Clone)]
pub struct TestOutbox(Arc<Mutex<OutboxLog>>);

struct OutboxLog {
    read: Vec<Frame>,
    queued: VecDeque<Frame>,
    reading: bool,
    capacity: usize,
    closed: bool,
}

impl TestOutbox {
    pub fn new(capacity: usize) -> Self {
        Self(Arc::new(Mutex::new(OutboxLog {
            read: vec![],
            queued: VecDeque::new(),
            reading: true,
            capacity,
            closed: false,
        })))
    }

    /// A frame the driver writes directly, such as the challenge.
    pub fn record(&self, frame: Frame) {
        self.0.lock().unwrap().read.push(frame);
    }

    pub fn close(&self) {
        self.0.lock().unwrap().closed = true;
    }

    pub fn stop_reading(&self) {
        self.0.lock().unwrap().reading = false;
    }

    /// Read one frame waiting in the send buffer.
    pub fn read_one(&self) -> Option<Frame> {
        let mut log = self.0.lock().unwrap();
        let frame = log.queued.pop_front()?;
        log.read.push(frame.clone());
        Some(frame)
    }

    pub fn queued(&self) -> usize {
        self.0.lock().unwrap().queued.len()
    }

    pub fn frames(&self) -> Vec<Frame> {
        self.0.lock().unwrap().read.clone()
    }

    pub fn is_closed(&self) -> bool {
        self.0.lock().unwrap().closed
    }
}

impl Outbox for TestOutbox {
    fn push(&self, frame: Frame) -> Result<(), Overflow> {
        let mut log = self.0.lock().unwrap();
        if log.closed {
            return Err(Overflow);
        }
        if log.reading {
            log.read.push(frame);
            return Ok(());
        }
        if log.queued.len() >= log.capacity {
            log.queued.clear();
            log.closed = true;
            return Err(Overflow);
        }
        log.queued.push_back(frame);
        Ok(())
    }

    fn terminate(&self, last: Option<Frame>) {
        let mut log = self.0.lock().unwrap();
        log.queued.clear();
        if let (false, Some(frame)) = (log.closed, last) {
            log.read.push(frame);
        }
        log.closed = true;
    }
}

/// A transport whose connections are channel pairs.
pub struct MemoryTransport(tokio::sync::Mutex<mpsc::UnboundedReceiver<MemoryConnection>>);

pub struct MemoryConnection {
    inbound: mpsc::UnboundedReceiver<Frame>,
    outbound: mpsc::UnboundedSender<Frame>,
}

/// The client end of a memory connection.
pub struct MemoryClient {
    pub send: mpsc::UnboundedSender<Frame>,
    pub recv: mpsc::UnboundedReceiver<Frame>,
}

#[derive(Clone)]
pub struct Connector(mpsc::UnboundedSender<MemoryConnection>);

impl MemoryTransport {
    pub fn new() -> (Self, Connector) {
        let (sender, receiver) = mpsc::unbounded_channel();
        (Self(tokio::sync::Mutex::new(receiver)), Connector(sender))
    }
}

impl Connector {
    pub fn connect(&self) -> MemoryClient {
        let (to_server, inbound) = mpsc::unbounded_channel();
        let (outbound, from_server) = mpsc::unbounded_channel();
        self.0
            .send(MemoryConnection { inbound, outbound })
            .expect("transport is running");
        MemoryClient {
            send: to_server,
            recv: from_server,
        }
    }
}

impl Transport for MemoryTransport {
    type Conn = MemoryConnection;

    async fn accept(&self) -> Result<MemoryConnection, PortError> {
        self.0
            .lock()
            .await
            .recv()
            .await
            .ok_or_else(|| PortError("stopped".into()))
    }
}

pub struct MemoryInbound(mpsc::UnboundedReceiver<Frame>);
pub struct MemoryOutbound(mpsc::UnboundedSender<Frame>);

impl Connection for MemoryConnection {
    type Inbound = MemoryInbound;
    type Outbound = MemoryOutbound;

    fn split(self) -> (MemoryInbound, MemoryOutbound) {
        (MemoryInbound(self.inbound), MemoryOutbound(self.outbound))
    }
}

impl Inbound for MemoryInbound {
    async fn recv(&mut self) -> Result<Option<Frame>, PortError> {
        Ok(self.0.recv().await)
    }
}

impl Outbound for MemoryOutbound {
    async fn send(&mut self, frame: Frame) -> Result<(), PortError> {
        self.0.send(frame).map_err(|_| PortError("closed".into()))
    }

    async fn close(self) {}
}
