#[cfg(unix)]
mod cold_storage;
mod database;
mod r2;

use std::{env, net::SocketAddr, path::PathBuf, process::ExitCode, time::Duration};

use axum::{http::StatusCode, routing::get, Router};
use database::Databases;
use r2::R2Config;
use sovra_server::auth;
use tokio::net::TcpListener;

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
    let listener = TcpListener::bind(config.listen)
        .await
        .map_err(|_| "bind listener")?;
    let mut databases =
        Databases::open_with_r2(&config.metadata_db, &config.queue_db, config.cold_storage)
            .map_err(|_| "initialize SQLite and cold storage")?;

    let router = Router::new().route("/healthz", get(|| async { StatusCode::OK }));
    let router = match config.webauthn {
        Some(config) => router.merge(auth::router(config, databases.metadata_path())?),
        None => router,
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
    }
}
