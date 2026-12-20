//! Gateway driver (docs/gateway.md). Runs connections from any
//! `sovra_ports::server::Transport` against the `sovra_gateway` domain.
//!
//! Nothing here names a WebSocket type; `websocket` is one adapter. Logs carry
//! fixed messages only: no device, account, challenge, signature, session or
//! envelope data (AGENTS.md invariant 2).

pub mod directory;
pub mod websocket;
pub mod wire;

use std::{
    collections::VecDeque,
    sync::{Arc, Mutex},
    time::Duration,
};

use sovra_gateway::{Accounts, Devices, Flow, Gateway, Outbox, Overflow};
use sovra_ports::{
    server::{Connection, Frame, Inbound, Outbound, PortError, Refusal, Transport},
    Clock,
};
use sovra_queue::Queue;
use sovra_sequencer::Sequencer;
use tokio::sync::Notify;

/// Per-connection limits applied by the driver.
#[derive(Debug, Clone, Copy)]
pub struct Settings {
    /// Frames waiting for the writer. Above this the connection is closed.
    pub outbox_frames: usize,
    /// Approximate bytes waiting for the writer. Above this the connection is closed.
    pub outbox_bytes: usize,
    /// Wall-clock wait for the challenge answer.
    pub auth_timeout: Duration,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            outbox_frames: 256,
            outbox_bytes: 4 * 1024 * 1024,
            auth_timeout: Duration::from_secs(30),
        }
    }
}

pub type SharedGateway<Q, S, D, A> = Arc<Mutex<Gateway<Q, S, D, A, BoundedOutbox>>>;

pub struct Driver<Q, S, D, A> {
    gateway: SharedGateway<Q, S, D, A>,
    clock: Arc<dyn Clock>,
    settings: Settings,
}

impl<Q, S, D, A> Driver<Q, S, D, A>
where
    Q: Queue + Send + 'static,
    S: Sequencer + Send + 'static,
    D: Devices + Send + 'static,
    A: Accounts + Send + 'static,
{
    pub fn new(
        gateway: Gateway<Q, S, D, A, BoundedOutbox>,
        clock: Arc<dyn Clock>,
        settings: Settings,
    ) -> Arc<Self> {
        Arc::new(Self {
            gateway: Arc::new(Mutex::new(gateway)),
            clock,
            settings,
        })
    }

    /// The shared domain state, for setup and inspection.
    pub fn gateway(&self) -> &SharedGateway<Q, S, D, A> {
        &self.gateway
    }

    /// Accept connections until the transport fails.
    pub async fn serve<T: Transport>(self: Arc<Self>, transport: T) -> PortError {
        loop {
            match transport.accept().await {
                Ok(connection) => {
                    tokio::spawn(self.clone().connection(connection));
                }
                Err(error) => return error,
            }
        }
    }

    /// Run one blocking domain call. Storage is SQLite, so it never runs on
    /// the async workers.
    async fn run<T: Send + 'static>(
        &self,
        action: impl FnOnce(&mut Gateway<Q, S, D, A, BoundedOutbox>) -> T + Send + 'static,
    ) -> Option<T> {
        let gateway = self.gateway.clone();
        tokio::task::spawn_blocking(move || {
            let mut gateway = gateway.lock().ok()?;
            Some(action(&mut gateway))
        })
        .await
        .ok()
        .flatten()
    }

    async fn connection<C: Connection>(self: Arc<Self>, connection: C) {
        let (mut inbound, mut outbound) = connection.split();
        let now = self.clock.now_unix();
        if self.run(move |gateway| gateway.admit(now)).await != Some(true) {
            tracing::info!("gateway connection over rate limit");
            return refuse(outbound, Refusal::Busy).await;
        }
        let Some(Ok(challenge)) = self.run(move |gateway| gateway.challenge(now)).await else {
            return refuse(outbound, Refusal::Unavailable).await;
        };
        if outbound.send(challenge.frame()).await.is_err() {
            return outbound.close().await;
        }
        let answer = match tokio::time::timeout(self.settings.auth_timeout, inbound.recv()).await {
            Ok(Ok(Some(frame))) => frame,
            _ => {
                tracing::info!("gateway authentication refused");
                return refuse(outbound, Refusal::Unauthorized).await;
            }
        };
        let outbox = BoundedOutbox::new(self.settings);
        let attached = outbox.clone();
        let now = self.clock.now_unix();
        let id = match self
            .run(move |gateway| gateway.authenticate(challenge, answer, attached, now))
            .await
        {
            Some(Ok(id)) => id,
            Some(Err(refusal)) => {
                tracing::info!("gateway authentication refused");
                return refuse(outbound, refusal).await;
            }
            None => return refuse(outbound, Refusal::Unavailable).await,
        };
        tracing::info!("gateway connection authenticated");

        let mut writer = tokio::spawn(write(outbox.clone(), outbound));
        let mut writer_done = false;
        loop {
            tokio::select! {
                incoming = inbound.recv() => match incoming {
                    Ok(Some(frame)) => {
                        let flow = self.run(move |gateway| gateway.handle(id, frame)).await;
                        if flow != Some(Flow::Open) {
                            break;
                        }
                    }
                    Ok(None) => break,
                    Err(_) => {
                        self.run(move |gateway| gateway.refuse(id, Refusal::Invalid)).await;
                        break;
                    }
                },
                _ = &mut writer => {
                    writer_done = true;
                    break;
                }
            }
        }
        if outbox.is_closed() {
            tracing::info!("gateway connection closed by server");
        }
        self.run(move |gateway| gateway.detach(id)).await;
        if !writer_done {
            let _ = writer.await;
        }
    }
}

async fn refuse<O: Outbound>(mut outbound: O, refusal: Refusal) {
    let _ = outbound.send(Frame::Refused(refusal)).await;
    outbound.close().await;
}

/// Drain the outbox. A closed outbox stops a send that is stuck on a slow
/// client; the remaining backlog is resumed from the cursor on reconnect.
async fn write<O: Outbound>(outbox: BoundedOutbox, mut outbound: O) {
    while let Some(frame) = outbox.next().await {
        let sent = tokio::select! {
            biased;
            sent = outbound.send(frame) => sent.is_ok(),
            () = outbox.closed() => false,
        };
        if !sent {
            outbox.terminate(None);
            break;
        }
    }
    outbound.close().await;
}

/// The bounded send buffer of one connection. Clones share the buffer.
#[derive(Clone)]
pub struct BoundedOutbox(Arc<OutboxInner>);

struct OutboxInner {
    state: Mutex<OutboxState>,
    notify: Notify,
    max_frames: usize,
    max_bytes: usize,
}

#[derive(Default)]
struct OutboxState {
    frames: VecDeque<(Frame, usize)>,
    bytes: usize,
    closed: bool,
}

impl BoundedOutbox {
    pub fn new(settings: Settings) -> Self {
        Self(Arc::new(OutboxInner {
            state: Mutex::default(),
            notify: Notify::new(),
            max_frames: settings.outbox_frames,
            max_bytes: settings.outbox_bytes,
        }))
    }

    fn with_state<T>(&self, action: impl FnOnce(&mut OutboxState) -> T) -> T {
        let mut state = self
            .0
            .state
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        action(&mut state)
    }

    pub fn is_closed(&self) -> bool {
        self.with_state(|state| state.closed)
    }

    /// The next queued frame, or `None` once closed and drained.
    pub async fn next(&self) -> Option<Frame> {
        loop {
            let notified = self.0.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let next = self.with_state(|state| match state.frames.pop_front() {
                Some((frame, weight)) => {
                    state.bytes -= weight;
                    Some(Some(frame))
                }
                None if state.closed => Some(None),
                None => None,
            });
            if let Some(next) = next {
                return next;
            }
            notified.await;
        }
    }

    async fn closed(&self) {
        loop {
            let notified = self.0.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.is_closed() {
                return;
            }
            notified.await;
        }
    }
}

fn weight(frame: &Frame) -> usize {
    const OVERHEAD: usize = 128;
    match frame {
        Frame::Deliver { envelope, .. } => OVERHEAD + envelope.ciphertext.len(),
        _ => OVERHEAD,
    }
}

impl Outbox for BoundedOutbox {
    fn push(&self, frame: Frame) -> Result<(), Overflow> {
        let pushed = self.with_state(|state| {
            if state.closed {
                return Err(Overflow);
            }
            let weight = weight(&frame);
            if state.frames.len() >= self.0.max_frames || state.bytes + weight > self.0.max_bytes {
                state.frames.clear();
                state.bytes = 0;
                state.closed = true;
                return Err(Overflow);
            }
            state.bytes += weight;
            state.frames.push_back((frame, weight));
            Ok(())
        });
        self.0.notify.notify_waiters();
        pushed
    }

    fn terminate(&self, last: Option<Frame>) {
        self.with_state(|state| {
            let already = state.closed;
            state.frames.clear();
            state.bytes = 0;
            state.closed = true;
            if let (false, Some(frame)) = (already, last) {
                state.frames.push_back((frame, 0));
            }
        });
        self.0.notify.notify_waiters();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn settings(frames: usize) -> Settings {
        Settings {
            outbox_frames: frames,
            ..Settings::default()
        }
    }

    #[tokio::test]
    async fn overflow_closes_and_drops_queued_frames() {
        let outbox = BoundedOutbox::new(settings(2));
        assert_eq!(outbox.push(Frame::Ready), Ok(()));
        assert_eq!(outbox.push(Frame::Ready), Ok(()));
        assert_eq!(outbox.push(Frame::Ready), Err(Overflow));
        assert!(outbox.is_closed());
        assert_eq!(outbox.next().await, None);
        assert_eq!(outbox.push(Frame::Ready), Err(Overflow));
    }

    #[tokio::test]
    async fn terminate_replaces_queued_frames_with_the_refusal() {
        let outbox = BoundedOutbox::new(settings(8));
        outbox.push(Frame::Ready).unwrap();
        outbox.terminate(Some(Frame::Refused(Refusal::Unauthorized)));
        assert_eq!(
            outbox.next().await,
            Some(Frame::Refused(Refusal::Unauthorized))
        );
        assert_eq!(outbox.next().await, None);
    }
}
