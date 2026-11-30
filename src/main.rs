//! proxpulse-judge: self-hosted proxy-check backend.
//!
//! One GET /judge replaces several third-party calls (ip-api, httpbin):
//! it sees the proxy exit IP, resolves geo from LOCAL .mmdb files,
//! echoes headers for anonymity analysis and serves fixed content
//! for tamper checks.
mod app;
mod config;
mod geo;
mod logic;
mod metrics;
mod ratelimit;
mod server;
mod sign;

use std::{
    net::{Ipv4Addr, SocketAddr},
    path::Path,
    sync::Arc,
    time::Duration,
};

use app::{AppState, REQUEST_TIMEOUT, VERSION};
use config::Config;
use geo::GeoPool;

/// Request headers must arrive within this time (slowloris guard).
const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(10);
const MONITOR_CONNECTIONS: usize = 16;
/// A response write that makes no progress for this long closes the connection.
const WRITE_TIMEOUT: Duration = Duration::from_secs(30);
/// A connection takes no new request after this time; one still busy is
/// dropped when the shutdown grace has passed as well.
const MAX_CONNECTION_AGE: Duration = Duration::from_secs(300);

fn healthcheck(addr: SocketAddr) -> bool {
    use std::io::{Read, Write};
    // Two seconds for connect and two for read stays below the Docker
    // healthcheck timeout (5s) instead of potentially taking 8s.
    let mut s = match std::net::TcpStream::connect_timeout(&addr, Duration::from_secs(2)) {
        Ok(s) => s,
        Err(_) => return false,
    };
    s.set_read_timeout(Some(Duration::from_secs(2))).ok();
    if s.write_all(b"GET /healthz HTTP/1.0\r\nHost: x\r\n\r\n")
        .is_err()
    {
        return false;
    }
    let mut resp = Vec::new();
    let mut buf = [0u8; 256];
    while resp.len() < 1024 {
        let n = s.read(&mut buf).unwrap_or(0);
        if n == 0 {
            break;
        }
        resp.extend_from_slice(&buf[..n]);
        if resp.windows(2).any(|w| w == b"\r\n") {
            break;
        }
    }
    // Check the status line, not an arbitrary "200" elsewhere in headers.
    let text = String::from_utf8_lossy(&resp);
    text.lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        == Some("200")
}

async fn shutdown_signal() {
    // Without a Ctrl+C handler, wait for SIGTERM alone instead of shutting
    // down at once.
    let ctrl_c = async {
        if tokio::signal::ctrl_c().await.is_err() {
            std::future::pending::<()>().await;
        }
    };
    // Docker sends SIGTERM on `stop` — without this arm the container
    // would die mid-request instead of draining gracefully.
    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut s) => {
                s.recv().await;
            }
            // no SIGTERM source: never resolve
            Err(_) => std::future::pending::<()>().await,
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();
    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
    tracing::info!("shutdown signal received, draining connections");
}

#[tokio::main]
async fn main() {
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    // Colour only on a terminal: Docker and journald logs got escape codes.
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_ansi(std::io::IsTerminal::is_terminal(&std::io::stdout()))
        .init();

    if std::env::args().any(|a| a == "--healthcheck") {
        let healthy = config::probe_addr().is_some_and(healthcheck);
        std::process::exit(i32::from(!healthy));
    }

    let geo_dir = config::geo_dir(std::env::var("GEO_DIR").ok().as_deref());
    if std::env::args().any(|a| a == "--check-geo") {
        match GeoPool::open(Path::new(&geo_dir)).verify() {
            Ok(()) => std::process::exit(0),
            Err(e) => {
                eprintln!("geo validation failed: {e}");
                std::process::exit(1);
            }
        }
    }

    let cfg = match Config::from_env() {
        Ok(cfg) => cfg,
        Err(e) => {
            tracing::error!("invalid configuration: {e}");
            std::process::exit(1);
        }
    };
    let state = Arc::new(AppState::new(GeoPool::open(Path::new(&cfg.geo_dir)), &cfg));
    let app = app::build_app(state.clone());

    let addr = SocketAddr::new(cfg.bind, cfg.port);
    tracing::info!(
        "proxpulse-judge v{VERSION} on {addr} (trust_proxy={}, trust_cf={}, rate_per_minute={}, edge_headers={:?}, metrics={}, signing_key={} {})",
        cfg.trust_proxy,
        cfg.trust_cf,
        cfg.rate_per_minute,
        cfg.edge_headers,
        if cfg.metrics_token.is_some() {
            "bearer"
        } else {
            "disabled"
        },
        cfg.signer.key_id,
        if cfg.signer.ephemeral {
            "(generated, changes on restart)"
        } else {
            "(SIGNING_KEY)"
        },
    );
    let listener = bind_listener(addr).await;
    let limits = server::Limits {
        header_read_timeout: HEADER_READ_TIMEOUT,
        max_connections: cfg.max_connections,
        write_timeout: WRITE_TIMEOUT,
        max_connection_age: MAX_CONNECTION_AGE,
        shutdown_grace: REQUEST_TIMEOUT + Duration::from_secs(5),
    };
    let Some(port) = cfg.monitor_port else {
        server::serve(listener, app, limits, shutdown_signal()).await;
        return;
    };

    let monitor_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    let monitor = bind_listener(monitor_addr).await;
    tracing::info!(%monitor_addr, "local monitoring listener");
    let monitor_limits = server::Limits {
        max_connections: MONITOR_CONNECTIONS,
        ..limits
    };
    let (closing, _) = tokio::sync::watch::channel(false);
    let shutdown = async {
        shutdown_signal().await;
        closing.send_replace(true);
    };
    tokio::join!(
        shutdown,
        server::serve(
            listener,
            app,
            limits,
            wait_for_shutdown(closing.subscribe())
        ),
        server::serve(
            monitor,
            app::build_monitor_app(state),
            monitor_limits,
            wait_for_shutdown(closing.subscribe())
        ),
    );
}

async fn bind_listener(addr: SocketAddr) -> tokio::net::TcpListener {
    match tokio::net::TcpListener::bind(addr).await {
        Ok(listener) => listener,
        Err(e) => {
            tracing::error!("cannot bind {addr}: {e}");
            std::process::exit(1);
        }
    }
}

async fn wait_for_shutdown(mut closing: tokio::sync::watch::Receiver<bool>) {
    let _ = closing.wait_for(|done| *done).await;
}
