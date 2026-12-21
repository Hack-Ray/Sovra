#[cfg(unix)]
mod cold_storage;
mod database;
mod r2;

use std::{env, net::SocketAddr, path::PathBuf, process::ExitCode, sync::Arc, time::Duration};

use axum::{http::StatusCode, routing::get, Router};
use database::Databases;
use r2::R2Config;
use sovra_gateway::{Gateway, Limits};
use sovra_ports::SystemClock;
use sovra_server::{
    auth,
    gateway::{
        directory::{DirectoryDevices, PasskeyAccounts},
        websocket, webtransport, Driver, Settings,
    },
};
use tokio::net::TcpListener;

/// Upgraded sockets waiting for the gateway; more answer 503 before upgrading.
const GATEWAY_BACKLOG: usize = 64;

struct Config {
    listen: SocketAddr,
    metadata_db: PathBuf,
    queue_db: PathBuf,
    cold_storage: Option<R2Config>,
    webauthn: Option<auth::Config>,
}

impl Config {
    fn from_env() -> Result<Self, &'static str> {
        let listen = env::var("SOVRA_LISTEN_ADDR")
            .ok()
            .and_then(|value| value.parse().ok())
            .ok_or("SOVRA_LISTEN_ADDR must be a socket address")?;
        Ok(Self {
            listen,
            metadata_db: db_path("SOVRA_METADATA_DB")?,
            queue_db: db_path("SOVRA_QUEUE_DB")?,
            cold_storage: R2Config::from_env()?,
            webauthn: auth::Config::from_env()?,
        })
    }
}

fn db_path(key: &'static str) -> Result<PathBuf, &'static str> {
    env::var_os(key)
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
        .ok_or(key)
}

#[tokio::main]
async fn main() -> ExitCode {
    tracing_subscriber::fmt().init();
    match run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(stage) => {
            tracing::error!(stage, "server stopped");
            ExitCode::FAILURE
        }
    }
}

fn webtransport_listener() -> Result<Option<webtransport::WebTransport>, &'static str> {
    use quinn::rustls::pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer};

    let Some(addr) = env::var_os("SOVRA_WEBTRANSPORT_ADDR") else {
        return Ok(None);
    };
    let addr = addr
        .to_str()
        .and_then(|s| s.parse().ok())
        .ok_or("WebTransport address")?;
    let certs = CertificateDer::pem_file_iter(db_path("SOVRA_WEBTRANSPORT_CERT")?)
        .map_err(|_| "WebTransport certificate file")?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| "WebTransport certificate")?;
    let key = PrivateKeyDer::from_pem_file(db_path("SOVRA_WEBTRANSPORT_KEY")?)
        .map_err(|_| "WebTransport TLS key")?;
    let origin = env::var("SOVRA_WEBAUTHN_ORIGIN").map_err(|_| "WebTransport origin")?;
    webtransport::bind(
        addr,
        certs,
        key,
        origin.trim_end_matches('/').to_owned(),
        GATEWAY_BACKLOG,
    )
    .map(Some)
}

async fn run() -> Result<(), &'static str> {
    let config = Config::from_env()?;
    let listener = TcpListener::bind(config.listen)
        .await
        .map_err(|_| "bind listener")?;
    let mut databases =
        Databases::open_with_r2(&config.metadata_db, &config.queue_db, config.cold_storage)
            .map_err(|_| "initialize SQLite and cold storage")?;

    let router = Router::new().route("/healthz", get(|| async { StatusCode::OK }));
    // The gateway needs passkey sessions, so it runs only with WebAuthn.
    let (router, gateway) = match config.webauthn {
        Some(config) => {
            let (auth, sessions) = auth::router_with_sessions(config, databases.metadata_path())?;
            let (queue, sequencer, directory) = databases
                .gateway_backend()
                .map_err(|_| "open gateway storage")?;
            let driver = Driver::new(
                Gateway::new(
                    queue,
                    sequencer,
                    DirectoryDevices(directory),
                    PasskeyAccounts(sessions),
                    Limits::default(),
                ),
                Arc::new(SystemClock),
                Settings::default(),
            );
            let (socket, transport) = websocket::websocket(GATEWAY_BACKLOG);
            let quic = webtransport_listener()?;
            let serve = async move {
                if let Some(quic) = quic {
                    tokio::select! {
                        error = driver.clone().serve(quic) => error,
                        error = driver.serve(transport) => error,
                    }
                } else {
                    driver.serve(transport).await
                }
            };
            (router.merge(auth).merge(socket), Some(serve))
        }
        None => (router, None),
    };
    let gateway = async {
        match gateway {
            Some(serve) => {
                serve.await;
                Err("gateway listener")
            }
            None => std::future::pending().await,
        }
    };
    tracing::info!("server ready");
    let serve = async {
        axum::serve(
            listener,
            router.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
        .map_err(|_| "serve HTTP")
    };
    let maintenance = async move {
        let mut interval = tokio::time::interval(Duration::from_secs(60));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            interval.tick().await;
            databases = tokio::task::spawn_blocking(move || {
                databases.maintain_queue();
                databases
            })
            .await
            .map_err(|_| "queue maintenance task")?;
        }
    };
    tokio::select! {
        result = serve => result,
        result = maintenance => result,
        result = gateway => result,
    }
}
