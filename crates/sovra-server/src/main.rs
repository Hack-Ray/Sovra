#[cfg(unix)]
mod cold_storage;
mod database;
mod r2;

use std::{
    env,
    net::SocketAddr,
    path::PathBuf,
    process::ExitCode,
    sync::Arc,
    time::{Duration, Instant},
};

use axum::{http::StatusCode, routing::get, Router};
use database::Databases;
use r2::R2Config;
use sovra_gateway::{Gateway, Limits};
use sovra_ports::SystemClock;
use sovra_server::{
    auth,
    gateway::{directory::PasskeyAccounts, websocket, Driver, Settings},
    push::{Store, Vapid, WebPush},
};
use tokio::net::TcpListener;

/// Upgraded sockets waiting for the gateway; more answer 503 before upgrading.
const GATEWAY_BACKLOG: usize = 64;

/// The inactivity review runs hourly. The first one waits, so that devices
/// can reconnect after an outage. This may be their only grace period: time
/// the server was down counts as absence and toward the final reminder's day.
const REVIEW_INTERVAL: Duration = Duration::from_secs(60 * 60);
const FIRST_REVIEW: Duration = Duration::from_secs(10 * 60);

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

async fn run() -> Result<(), &'static str> {
    let config = Config::from_env()?;
    let vapid = Vapid::from_env()?;
    let listener = TcpListener::bind(config.listen)
        .await
        .map_err(|_| "bind listener")?;
    let mut databases =
        Databases::open_with_r2(&config.metadata_db, &config.queue_db, config.cold_storage)
            .map_err(|_| "initialize SQLite and cold storage")?;

    let router = Router::new().route("/healthz", get(|| async { StatusCode::OK }));
    // The gateway needs passkey sessions, so it runs only with WebAuthn.
    let (router, gateway) = match config.webauthn {
        Some(webauthn) => {
            let (auth, sessions) = auth::router_with_sessions(webauthn, databases.metadata_path())?;
            let (queue, sequencer, devices) = databases
                .gateway_backend()
                .map_err(|_| "open gateway storage")?;
            let mut gateway = Gateway::new(
                queue,
                sequencer,
                devices,
                PasskeyAccounts(sessions),
                Limits::default(),
            );
            let push = if let Some(vapid) = vapid {
                let db =
                    rusqlite::Connection::open(&config.queue_db).map_err(|_| "open push store")?;
                let store = Store::new(db);
                gateway.set_push_settings(Box::new(store.clone()));
                Some(Arc::new(WebPush(store, vapid)))
            } else {
                None
            };
            let driver = Driver::new(gateway, Arc::new(SystemClock), Settings::default());
            if let Some(provider) = push {
                let gateway = driver.gateway().clone();
                tokio::spawn(async move {
                    let mut interval = tokio::time::interval(Duration::from_secs(1));
                    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                    loop {
                        interval.tick().await;
                        let gateway = gateway.clone();
                        let provider = provider.clone();
                        let tick = tokio::task::spawn_blocking(move || {
                            provider.0.tick(&SystemClock, provider.as_ref(), |device| {
                                gateway.lock().ok()?.push_online(device).ok()
                            })
                        })
                        .await;
                        if !matches!(tick, Ok(Ok(()))) {
                            tracing::warn!("push worker failed");
                        }
                    }
                });
            }
            let (socket, transport) = websocket::websocket(GATEWAY_BACKLOG);
            (router.merge(auth).merge(socket), Some((driver, transport)))
        }
        None => (router, None),
    };
    let reviewer = gateway.as_ref().map(|(driver, _)| driver.clone());
    let gateway = async {
        match gateway {
            Some((driver, transport)) => {
                driver.serve(transport).await;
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
        let mut next_review = Instant::now() + FIRST_REVIEW;
        loop {
            interval.tick().await;
            // Without a gateway no device can make contact, so nobody is
            // away. Live connections are recorded before the review; if that
            // fails, the next tick tries again.
            let review = match &reviewer {
                Some(driver) if Instant::now() >= next_review => driver.refresh().await,
                _ => false,
            };
            databases = tokio::task::spawn_blocking(move || {
                if review {
                    databases.review_devices();
                }
                databases.maintain_queue();
                databases
            })
            .await
            .map_err(|_| "queue maintenance task")?;
            if let (true, Some(driver)) = (review, &reviewer) {
                next_review = Instant::now() + REVIEW_INTERVAL;
                driver.refresh().await;
            }
        }
    };
    tokio::select! {
        result = serve => result,
        result = maintenance => result,
        result = gateway => result,
    }
}
