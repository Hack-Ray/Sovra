//! One WebTransport session per QUIC connection. The server opens the gateway
//! stream so a browser can receive its challenge without first writing bytes.
use std::{net::SocketAddr, sync::Arc, time::Duration};

use futures_util::{SinkExt, StreamExt};
use quinn::{
    rustls::{
        self,
        pki_types::{CertificateDer, PrivateKeyDer},
    },
    Endpoint, RecvStream, SendStream,
};
use sovra_ports::server::{Connection, Frame, Inbound, Outbound, PortError, Transport};
use tokio::sync::{mpsc, Mutex};
use tokio_util::codec::{FramedRead, FramedWrite, LengthDelimitedCodec};
use wtransport_proto::{
    frame::Frame as H3Frame,
    headers::Headers,
    ids::{SessionId, StreamId},
    session::{SessionRequest, SessionResponse},
    settings::Settings,
    varint::VarInt,
    WEBTRANSPORT_ALPN,
};

use super::{websocket::MAX_MESSAGE_BYTES, wire};

// Outbound delivery frames add a group ID and sequence/epoch metadata.
const MAX_DELIVERY_BYTES: usize = MAX_MESSAGE_BYTES + 256;

fn transport_config() -> quinn::TransportConfig {
    let mut transport = quinn::TransportConfig::default();
    transport
        .max_concurrent_bidi_streams(1u32.into()) // extended CONNECT
        .max_concurrent_uni_streams(3u32.into()) // control and QPACK
        .stream_receive_window((128 * 1024u32).into())
        .receive_window((512 * 1024u32).into())
        .send_window(2 * 1024 * 1024)
        .datagram_receive_buffer_size(Some(16 * 1024))
        .datagram_send_buffer_size(16 * 1024)
        .keep_alive_interval(Some(Duration::from_secs(10)));
    transport
}

pub struct WebTransport {
    pub local_addr: SocketAddr,
    ready: Mutex<mpsc::Receiver<Session>>,
    listener: tokio::task::JoinHandle<()>,
}

impl Drop for WebTransport {
    fn drop(&mut self) {
        self.listener.abort();
    }
}

pub fn bind(
    addr: SocketAddr,
    certs: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
    origin: String,
    backlog: usize,
) -> Result<WebTransport, &'static str> {
    let mut tls = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .map_err(|_| "WebTransport TLS")?
    .with_no_client_auth()
    .with_single_cert(certs, key)
    .map_err(|_| "WebTransport certificate")?;
    tls.alpn_protocols = vec![WEBTRANSPORT_ALPN.to_vec()];
    let crypto =
        quinn::crypto::rustls::QuicServerConfig::try_from(tls).map_err(|_| "WebTransport QUIC")?;
    let mut config = quinn::ServerConfig::with_crypto(Arc::new(crypto));
    config.transport_config(Arc::new(transport_config()));
    let endpoint = Endpoint::server(config, addr).map_err(|_| "WebTransport listener")?;
    let local_addr = endpoint.local_addr().map_err(|_| "WebTransport address")?;
    Ok(listen(endpoint, local_addr, origin, backlog))
}

// The driver may cancel accept() on every sweep. Keep handshakes in separate
// tasks and count in-flight and completed ones against the same backlog.
fn listen(
    endpoint: Endpoint,
    local_addr: SocketAddr,
    origin: String,
    backlog: usize,
) -> WebTransport {
    let (tx, ready) = mpsc::channel(backlog);
    let listener = tokio::spawn(async move {
        while let Some(incoming) = endpoint.accept().await {
            let Ok(permit) = tx.clone().try_reserve_owned() else {
                incoming.refuse();
                continue;
            };
            let origin = origin.clone();
            tokio::spawn(async move {
                if let Ok(Some(session)) =
                    tokio::time::timeout(Duration::from_secs(5), handshake(incoming, &origin)).await
                {
                    permit.send(session);
                }
            });
        }
    });
    WebTransport {
        local_addr,
        ready: Mutex::new(ready),
        listener,
    }
}

impl Transport for WebTransport {
    type Conn = Session;
    async fn accept(&self) -> Result<Session, PortError> {
        self.ready.lock().await.recv().await.ok_or_else(closed)
    }
}

async fn varint(stream: &mut RecvStream) -> Option<u64> {
    let mut bytes = [0; 8];
    stream.read_exact(&mut bytes[..1]).await.ok()?;
    let size = 1 << (bytes[0] >> 6);
    bytes[0] &= 63;
    stream.read_exact(&mut bytes[1..size]).await.ok()?;
    Some(bytes[..size].iter().fold(0, |n, b| n * 256 + u64::from(*b)))
}

async fn headers(stream: &mut RecvStream) -> Option<Headers> {
    if varint(stream).await? != 1 {
        return None;
    }
    let len = varint(stream).await?;
    if len > 16384 {
        return None;
    }
    let mut payload = vec![0; len as usize];
    stream.read_exact(&mut payload).await.ok()?;
    Headers::with_frame(&H3Frame::new_headers(payload.into())).ok()
}

async fn handshake(incoming: quinn::Incoming, origin: &str) -> Option<Session> {
    let conn = incoming.await.ok()?;
    let mut control = conn.open_uni().await.ok()?;
    let mut settings = vec![0]; // HTTP/3 control stream
    Settings::builder()
        .enable_connect_protocol()
        .enable_h3_datagrams()
        .enable_webtransport()
        .webtransport_max_sessions(VarInt::from_u32(1))
        .build()
        .generate_frame()
        .write(&mut settings)
        .ok()?;
    control.write_all(&settings).await.ok()?;

    let (mut response, mut request) = conn.accept_bi().await.ok()?;
    let mut fields = headers(&mut request).await?;
    // wtransport-proto 0.7 accepts the legacy spelling only. Normalize
    // this one alias before its regular extended CONNECT validation.
    if fields.get(":protocol") == Some("webtransport-h3") {
        fields.insert(":protocol", "webtransport");
    }
    let connect = SessionRequest::try_from(fields).ok()?;
    if connect.path() != "/gateway"
        || connect.origin() != Some(origin)
        || format!("https://{}", connect.authority()) != origin
    {
        return None;
    }
    let id = SessionId::try_from_session_stream(StreamId::new(
        VarInt::try_from(u64::from(request.id())).ok()?,
    ))
    .ok()?;
    let mut ok = SessionResponse::ok();
    ok.add("sec-webtransport-http3-draft", "draft02");
    let mut bytes = Vec::new();
    ok.headers().generate_frame().write(&mut bytes).ok()?;
    response.write_all(&bytes).await.ok()?;
    let (mut send, recv) = conn.open_bi().await.ok()?;
    bytes.clear();
    H3Frame::new_webtransport(id).write(&mut bytes).ok()?;
    send.write_all(&bytes).await.ok()?;
    Some(Session {
        send,
        recv,
        request,
        _control: control,
        _response: response,
    })
}

pub struct Session {
    send: SendStream,
    recv: RecvStream,
    request: RecvStream,
    _control: SendStream,
    _response: SendStream,
}

pub struct Reader {
    frames: FramedRead<RecvStream, LengthDelimitedCodec>,
    request: RecvStream,
}
pub struct Writer {
    frames: FramedWrite<SendStream, LengthDelimitedCodec>,
    _control: SendStream,
    _response: SendStream,
}

impl Connection for Session {
    type Inbound = Reader;
    type Outbound = Writer;
    fn split(self) -> (Reader, Writer) {
        let mut inbound = LengthDelimitedCodec::builder();
        inbound.max_frame_length(MAX_MESSAGE_BYTES);
        let mut outbound = LengthDelimitedCodec::builder();
        outbound.max_frame_length(MAX_DELIVERY_BYTES);
        (
            Reader {
                frames: inbound.new_read(self.recv),
                request: self.request,
            },
            Writer {
                frames: outbound.new_write(self.send),
                _control: self._control,
                _response: self._response,
            },
        )
    }
}

fn closed() -> PortError {
    PortError("WebTransport stream closed".into())
}

impl Inbound for Reader {
    async fn recv(&mut self) -> Result<Option<Frame>, PortError> {
        tokio::select! {
            _ = self.request.read_chunk(1, true) => Ok(None),
            next = self.frames.next() => next.map(|result| {
                let bytes = result.map_err(|_| closed())?;
                std::str::from_utf8(&bytes).ok().and_then(|s|wire::decode(s).ok())
                    .ok_or_else(|| PortError("undecodable gateway frame".into()))
            }).transpose(),
        }
    }
}

impl Outbound for Writer {
    async fn send(&mut self, frame: Frame) -> Result<(), PortError> {
        self.frames
            .send(axum::body::Bytes::from(wire::encode(&frame)))
            .await
            .map_err(|_| closed())
    }
    async fn close(self) {
        let mut send = self.frames.into_inner();
        if send.finish().is_ok() {
            let _ = tokio::time::timeout(Duration::from_secs(1), send.stopped()).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use quinn::crypto::rustls::QuicClientConfig;

    #[tokio::test]
    async fn both_tokens_exchange_frames_across_udp_rebinding() {
        for token in ["webtransport", "webtransport-h3"] {
            tokio::time::timeout(Duration::from_secs(5), exchange(token, false))
                .await
                .unwrap();
        }
    }

    #[tokio::test]
    async fn idle_session_remains_connected() {
        tokio::time::timeout(Duration::from_secs(40), exchange("webtransport", true))
            .await
            .unwrap();
    }

    async fn exchange(token: &str, idle: bool) {
        let identity = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let cert = identity.cert.der().clone();
        let key = rustls::pki_types::PrivatePkcs8KeyDer::from(identity.signing_key.serialize_der());
        let addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let server = bind(
            addr,
            vec![cert.clone()],
            key.into(),
            "https://localhost".into(),
            2,
        )
        .unwrap();
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert).unwrap();
        let mut tls = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
        tls.alpn_protocols = vec![WEBTRANSPORT_ALPN.to_vec()];
        let mut client = Endpoint::client(addr).unwrap();
        client.set_default_client_config(quinn::ClientConfig::new(Arc::new(
            QuicClientConfig::try_from(tls).unwrap(),
        )));
        let conn = client
            .connect(server.local_addr, "localhost")
            .unwrap()
            .await
            .unwrap();
        let (mut req, mut res) = conn.open_bi().await.unwrap();
        let fields: Headers = [
            (":method", "CONNECT"),
            (":scheme", "https"),
            (":authority", "localhost"),
            (":protocol", token),
            (":path", "/gateway"),
            ("origin", "https://localhost"),
        ]
        .into_iter()
        .collect();
        let mut bytes = Vec::new();
        fields.generate_frame().write(&mut bytes).unwrap();
        req.write_all(&bytes).await.unwrap();
        assert_eq!(headers(&mut res).await.unwrap().get(":status"), Some("200"));
        let (mut input, mut output) = server.accept().await.unwrap().split();
        let (send, mut recv) = conn.accept_bi().await.unwrap();
        assert_eq!(varint(&mut recv).await, Some(0x41));
        assert_eq!(varint(&mut recv).await, Some(u64::from(req.id())));
        let mut send = FramedWrite::new(send, LengthDelimitedCodec::new());
        let mut recv = FramedRead::new(recv, LengthDelimitedCodec::new());
        assert!(
            tokio::time::timeout(Duration::from_millis(100), conn.open_bi())
                .await
                .is_err()
        );
        if idle {
            // Longer than the previous default idle timeout. The client
            // has no keepalive configured.
            tokio::time::sleep(Duration::from_secs(31)).await;
        }
        for n in 1..=2 {
            if n == 2 {
                client
                    .rebind(std::net::UdpSocket::bind(addr).unwrap())
                    .unwrap();
            }
            let frame = Frame::Resume {
                group: sovra_protocol::GroupId(n),
            };
            send.send(axum::body::Bytes::from(wire::encode(&frame)))
                .await
                .unwrap();
            assert_eq!(input.recv().await.unwrap(), Some(frame));
            output.send(Frame::Ready).await.unwrap();
            let bytes = recv.next().await.unwrap().unwrap();
            assert_eq!(
                wire::decode(std::str::from_utf8(&bytes).unwrap()).unwrap(),
                Frame::Ready
            );
        }
        use sovra_protocol::{DeviceId, Envelope, EnvelopeKind, Epoch, GroupId, MessageId, Seq};

        let mut envelope = Envelope {
            id: MessageId(1),
            group: GroupId(2),
            sender: DeviceId(3),
            kind: EnvelopeKind::Application,
            epoch: Epoch(u64::MAX),
            ciphertext: Vec::new(),
        };
        let overhead = wire::encode(&Frame::Send(envelope.clone())).len();
        envelope.ciphertext = vec![0; (MAX_MESSAGE_BYTES - overhead).div_ceil(2)];
        let sent = wire::encode(&Frame::Send(envelope.clone()));
        assert!(sent.len() <= MAX_MESSAGE_BYTES && sent.len() >= MAX_MESSAGE_BYTES - 1);
        let (_, received) = tokio::try_join!(
            async {
                send.send(axum::body::Bytes::from(sent))
                    .await
                    .map_err(|_| closed())
            },
            input.recv(),
        )
        .unwrap();
        assert!(matches!(received, Some(Frame::Send(_))));
        let delivery = Frame::Deliver {
            seq: Seq(u64::MAX),
            epoch_bound: Epoch(u64::MAX),
            envelope,
        };
        assert!(wire::encode(&delivery).len() > MAX_MESSAGE_BYTES);
        output.send(delivery.clone()).await.unwrap();
        let bytes = recv.next().await.unwrap().unwrap();
        assert!(wire::decode(std::str::from_utf8(&bytes).unwrap()).unwrap() == delivery);
    }
}
