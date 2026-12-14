#[cfg(unix)]
mod cold_storage;
mod database;

use std::{env, net::SocketAddr, path::PathBuf, process::ExitCode, time::Duration};

use axum::{http::StatusCode, routing::get, Router};
use database::Databases;
use tokio::net::TcpListener;

struct Config {
    listen: SocketAddr,
    metadata_db: PathBuf,
    queue_db: PathBuf,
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
        Databases::open(&config.metadata_db, &config.queue_db).map_err(|_| "initialize SQLite")?;

    let router = Router::new().route("/healthz", get(|| async { StatusCode::OK }));
    tracing::info!("server ready");
    let serve = async {
        axum::serve(listener, router)
            .await
            .map_err(|_| "serve HTTP")
    };
    let maintenance = async {
        let mut interval = tokio::time::interval(Duration::from_secs(60));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            interval.tick().await;
            tokio::task::block_in_place(|| databases.maintain_queue());
        }
    };
    tokio::select! {
        result = serve => result,
        () = maintenance => Ok(()),
    }
}
