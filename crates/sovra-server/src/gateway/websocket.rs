//! WebSocket adapter for the gateway `Transport` port: `GET /gateway`
//! upgrades and hands the socket to the driver. Frames are JSON text
//! messages (`wire`). The rest of the gateway never sees these types.

use std::time::Duration;

use axum::{
    extract::{
        ws::{Message, WebSocket},
        State, WebSocketUpgrade,
    },
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::get,
    Router,
};
use sovra_ports::server::{Connection, Frame, Inbound, Outbound, PortError, Transport};
use tokio::{
    sync::{mpsc, Mutex},
    task::JoinHandle,
};

use super::wire;

/// Largest accepted text message. Byte arrays expand about four times in JSON.
pub const MAX_MESSAGE_BYTES: usize = 1024 * 1024;
const CLOSE_GRACE: Duration = Duration::from_secs(1);

pub struct WebSocketTransport {
    upgraded: Mutex<mpsc::Receiver<WebSocket>>,
}

/// The upgrade route and the transport that yields its sockets. Upgrades wait
/// in a queue of `backlog`; a full queue answers 503 before upgrading.
pub fn websocket(backlog: usize) -> (Router, WebSocketTransport) {
    let (sender, receiver) = mpsc::channel(backlog);
    let router = Router::new()
        .route("/gateway", get(upgrade))
        .with_state(sender);
    (
        router,
        WebSocketTransport {
            upgraded: Mutex::new(receiver),
        },
    )
}

async fn upgrade(
    State(sender): State<mpsc::Sender<WebSocket>>,
    upgrade: WebSocketUpgrade,
) -> Response {
    let Ok(permit) = sender.try_reserve_owned() else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    upgrade
        .max_message_size(MAX_MESSAGE_BYTES)
        .on_upgrade(move |socket| async move {
            permit.send(socket);
        })
}

impl Transport for WebSocketTransport {
    type Conn = WebSocketConnection;

    async fn accept(&self) -> Result<WebSocketConnection, PortError> {
        self.upgraded
            .lock()
            .await
            .recv()
            .await
            .map(WebSocketConnection)
            .ok_or_else(|| PortError("gateway listener stopped".into()))
    }
}

pub struct WebSocketConnection(WebSocket);

pub struct WebSocketInbound(mpsc::Receiver<Result<Frame, wire::DecodeError>>);

pub struct WebSocketOutbound {
    frames: mpsc::Sender<Frame>,
    pump: JoinHandle<()>,
}

impl Connection for WebSocketConnection {
    type Inbound = WebSocketInbound;
    type Outbound = WebSocketOutbound;

    fn split(self) -> (WebSocketInbound, WebSocketOutbound) {
        let (inbound, received) = mpsc::channel(16);
        let (frames, outgoing) = mpsc::channel(1);
        let pump = tokio::spawn(pump(self.0, inbound, outgoing));
        (
            WebSocketInbound(received),
            WebSocketOutbound { frames, pump },
        )
    }
}

/// Owns the socket. While a send waits on a slow client nothing is read,
/// which is fine: the driver's outbox limit decides when to give up.
async fn pump(
    mut socket: WebSocket,
    inbound: mpsc::Sender<Result<Frame, wire::DecodeError>>,
    mut outgoing: mpsc::Receiver<Frame>,
) {
    loop {
        tokio::select! {
            message = socket.recv() => {
                let decoded = match message {
                    Some(Ok(Message::Text(text))) => wire::decode(text.as_str()),
                    Some(Ok(Message::Binary(_))) => Err(wire::DecodeError),
                    Some(Ok(Message::Ping(_) | Message::Pong(_))) => continue,
                    Some(Ok(Message::Close(_)) | Err(_)) | None => break,
                };
                // The driver answers an undecodable frame with a refusal and closes.
                if inbound.send(decoded).await.is_err() {
                    break;
                }
            }
            frame = outgoing.recv() => match frame {
                Some(frame) => {
                    let text = wire::encode(&frame);
                    if socket.send(Message::Text(text.into())).await.is_err() {
                        break;
                    }
                }
                None => {
                    let _ = tokio::time::timeout(CLOSE_GRACE, socket.send(Message::Close(None))).await;
                    break;
                }
            },
        }
    }
}

impl Inbound for WebSocketInbound {
    async fn recv(&mut self) -> Result<Option<Frame>, PortError> {
        match self.0.recv().await {
            Some(Ok(frame)) => Ok(Some(frame)),
            Some(Err(_)) => Err(PortError("undecodable gateway frame".into())),
            None => Ok(None),
        }
    }
}

impl Outbound for WebSocketOutbound {
    async fn send(&mut self, frame: Frame) -> Result<(), PortError> {
        self.frames
            .send(frame)
            .await
            .map_err(|_| PortError("gateway connection closed".into()))
    }

    async fn close(self) {
        let Self { frames, mut pump } = self;
        drop(frames);
        if tokio::time::timeout(CLOSE_GRACE, &mut pump).await.is_err() {
            pump.abort();
        }
    }
}
