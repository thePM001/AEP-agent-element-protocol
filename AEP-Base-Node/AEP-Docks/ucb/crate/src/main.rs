//! AEP Universal Connect Bridge (UCB) - Rust binary entry point.

use aep_ucb::auth::bootstrap_auth;
use aep_ucb::bridge::UcbRuntime;
use aep_ucb::config::UcbConfig;
use aep_ucb::http::{build_router, AppState};
use clap::Parser;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Semaphore;
use tracing_subscriber::EnvFilter;

const UCB_TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
const UCB_HTTP_HEADER_TIMEOUT: Duration = Duration::from_secs(10);
const UCB_MAX_CONNECTIONS: usize = 256;

#[derive(Debug, Parser)]
#[command(name = "aep-ucb", about = "AEP 2.9 Universal Connect Bridge (Rust)")]
struct Cli {
    #[arg(long, env = "UCB_HOST")]
    host: Option<String>,
    #[arg(long, env = "UCB_PORT")]
    port: Option<u16>,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::from_default_env().add_directive("aep_ucb=info".parse()?))
        .init();

    let cli = Cli::parse();
    let mut config = UcbConfig::from_env();
    if let Some(host) = cli.host {
        config.listen_host = host;
    }
    if let Some(port) = cli.port {
        config.listen_port = port;
    }

    let runtime = Arc::new(UcbRuntime::new(config.clone())?);
    let confinement = runtime.validator.confinement_report();
    tracing::info!("{confinement}");
    eprintln!("{confinement}");
    if let Err(err) = runtime.verify_confinement_requirement() {
        eprintln!("ERROR: {err}");
        return Err(std::io::Error::other(err).into());
    }
    eprintln!(
        "UCB manifest signers registered: {} (strict manifests: {}, strict provenance: {}, strict did: {})",
        runtime.signers.len(),
        config.manifest_strict,
        config.provenance_strict,
        config.did_strict
    );
    // Health requests read the snapshot in memory. Only this task pings the lattice.
    runtime.spawn_health_refresh();
    let env_key = std::env::var("UCB_API_KEY").ok();
    let (auth, material) = bootstrap_auth(&config.data_dir, env_key.as_deref());

    if material.source == "generated" {
        if let Some(preview) = &material.key_preview {
            eprintln!(
                "UCB API key generated. Use Authorization: Bearer <key> for protected endpoints."
            );
            eprintln!("UCB key preview: {preview}");
        }
    }

    let base_path = std::env::var("UCB_BASE_PATH")
        .unwrap_or_default()
        .trim()
        .trim_end_matches('/')
        .to_string();

    let state = AppState {
        runtime,
        auth,
        base_path,
    };

    let app = build_router(state);
    let addr = format!("{}:{}", config.listen_host, config.listen_port);
    let tls_settings = aep_ucb::tls::TlsSettings::from_env();
    let listener = tokio::net::TcpListener::bind(&addr).await?;
    if tls_settings.enabled() {
        let acceptor =
            aep_ucb::tls::build_tls_acceptor(&tls_settings).map_err(std::io::Error::other)?;
        let mode = if tls_settings.client_ca_path.is_some() {
            "mTLS"
        } else {
            "TLS"
        };
        eprintln!("AEP Universal Connect Bridge (UCB) listening on https://{addr} [rust, {mode}]");
        eprintln!(
            "Secured dock: foreign ingress + internet egress only (no internal lattice attach)"
        );
        serve_tls_with_limits(
            listener,
            acceptor,
            app,
            UCB_TLS_HANDSHAKE_TIMEOUT,
            UCB_HTTP_HEADER_TIMEOUT,
            UCB_MAX_CONNECTIONS,
        )
        .await?;
    } else {
        eprintln!("AEP Universal Connect Bridge (UCB) listening on http://{addr} [rust]");
        eprintln!(
            "Secured dock: foreign ingress + internet egress only (no internal lattice attach)"
        );
        serve_plain_with_limits(listener, app, UCB_HTTP_HEADER_TIMEOUT, UCB_MAX_CONNECTIONS)
            .await?;
    }
    Ok(())
}

async fn serve_plain_with_limits(
    listener: tokio::net::TcpListener,
    app: axum::Router,
    header_timeout: Duration,
    max_connections: usize,
) -> std::io::Result<()> {
    use hyper::body::Incoming;
    use hyper_util::rt::{TokioIo, TokioTimer};
    use tower::ServiceExt;

    let permits = Arc::new(Semaphore::new(max_connections.max(1)));
    loop {
        let (stream, _) = listener.accept().await?;
        let Ok(permit) = permits.clone().try_acquire_owned() else {
            tracing::warn!("UCB connection limit reached; rejecting plaintext connection");
            drop(stream);
            continue;
        };
        let router = app.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let io = TokioIo::new(stream);
            let guarded =
                tower::Layer::layer(&aep_ucb::x402_egress::PreRouterUriGuardLayer, router);
            let svc = hyper::service::service_fn(move |req: hyper::Request<Incoming>| {
                let guarded = guarded.clone();
                async move { guarded.oneshot(req).await }
            });
            let _ = hyper::server::conn::http1::Builder::new()
                .timer(TokioTimer::new())
                .header_read_timeout(header_timeout)
                .serve_connection(io, svc)
                .await;
        });
    }
}

async fn serve_tls_with_limits(
    listener: tokio::net::TcpListener,
    acceptor: tokio_rustls::TlsAcceptor,
    app: axum::Router,
    tls_timeout: Duration,
    header_timeout: Duration,
    max_connections: usize,
) -> std::io::Result<()> {
    use hyper::body::Incoming;
    use hyper_util::rt::{TokioIo, TokioTimer};
    use tower::ServiceExt;

    let permits = Arc::new(Semaphore::new(max_connections.max(1)));
    loop {
        let (stream, _) = listener.accept().await?;
        let Ok(permit) = permits.clone().try_acquire_owned() else {
            tracing::warn!("UCB connection limit reached; rejecting TLS connection");
            drop(stream);
            continue;
        };
        let acceptor = acceptor.clone();
        let router = app.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let tls_stream = match tokio::time::timeout(tls_timeout, acceptor.accept(stream)).await
            {
                Ok(Ok(s)) => s,
                Ok(Err(_)) | Err(_) => return,
            };
            let peer_fp = tls_stream
                .get_ref()
                .1
                .peer_certificates()
                .and_then(aep_ucb::tls::peer_cert_sha256_hex)
                .map(aep_ucb::tls::PeerCertFingerprint);
            let io = TokioIo::new(tls_stream);
            let guarded =
                tower::Layer::layer(&aep_ucb::x402_egress::PreRouterUriGuardLayer, router);
            let svc = hyper::service::service_fn(move |mut req: hyper::Request<Incoming>| {
                let guarded = guarded.clone();
                let peer_fp = peer_fp.clone();
                async move {
                    if let Some(fp) = peer_fp {
                        req.extensions_mut().insert(fp);
                    }
                    guarded.oneshot(req).await
                }
            });
            let _ = hyper::server::conn::http1::Builder::new()
                .timer(TokioTimer::new())
                .header_read_timeout(header_timeout)
                .serve_connection(io, svc)
                .await;
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::routing::get;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn serve_plain_enforces_header_timeout_and_connection_cap() -> Result<(), String> {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(|e| e.to_string())?;
        let addr = listener.local_addr().map_err(|e| e.to_string())?;
        let app = axum::Router::new().route("/ping", get(|| async { "pong" }));
        let server = tokio::spawn(async move {
            let _ = serve_plain_with_limits(listener, app, Duration::from_millis(120), 1).await;
        });

        // Hold the sole slot with an incomplete HTTP header line.
        let mut slow = tokio::net::TcpStream::connect(addr)
            .await
            .map_err(|e| e.to_string())?;
        slow.write_all(b"GET /ping HTTP/1.1\r\n")
            .await
            .map_err(|e| e.to_string())?;

        // Give the accept loop a moment to acquire the sole permit, then confirm the 2nd socket closes.
        tokio::time::sleep(Duration::from_millis(25)).await;
        let mut excess = tokio::net::TcpStream::connect(addr)
            .await
            .map_err(|e| e.to_string())?;
        let mut buf = [0u8; 64];
        let n = tokio::time::timeout(Duration::from_millis(200), excess.read(&mut buf))
            .await
            .map_err(|_| String::from("excess connection was not closed"))?
            .map_err(|e| e.to_string())?;
        assert_eq!(n, 0, "expected immediate EOF when connection cap is full");

        // The stalled slowloris connection must be closed by header_read_timeout.
        let mut slow_buf = Vec::new();
        let read_res =
            tokio::time::timeout(Duration::from_secs(2), slow.read_to_end(&mut slow_buf)).await;
        assert!(
            read_res.is_ok(),
            "stalled header connection did not time out"
        );
        drop(slow);

        // Once the stalled slot is released, a normal HTTP request must succeed (no permit leak).
        tokio::time::sleep(Duration::from_millis(25)).await;
        let mut ok_stream = tokio::net::TcpStream::connect(addr)
            .await
            .map_err(|e| e.to_string())?;
        ok_stream
            .write_all(b"GET /ping HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
            .await
            .map_err(|e| e.to_string())?;
        let mut ok_buf = Vec::new();
        tokio::time::timeout(Duration::from_secs(2), ok_stream.read_to_end(&mut ok_buf))
            .await
            .map_err(|_| String::from("healthy request timed out after permit release"))?
            .map_err(|e| e.to_string())?;
        let ok_text = String::from_utf8_lossy(&ok_buf);
        assert!(
            ok_text.contains("200 OK") && ok_text.ends_with("pong"),
            "{ok_text}"
        );

        server.abort();
        Ok(())
    }

    #[tokio::test]
    async fn serve_tls_times_out_stalled_handshake() -> Result<(), String> {
        let cert = rcgen::generate_simple_self_signed(vec![String::from("localhost")])
            .map_err(|e| e.to_string())?;
        let cert_der = rustls_pki_types::CertificateDer::from(cert.cert.der().to_vec());
        let key_der = rustls_pki_types::PrivateKeyDer::Pkcs8(
            rustls_pki_types::PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der()),
        );
        let cfg = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)
        .map_err(|e| e.to_string())?;
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(cfg));

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(|e| e.to_string())?;
        let addr = listener.local_addr().map_err(|e| e.to_string())?;
        let app = axum::Router::new().route("/ping", get(|| async { "pong" }));
        let server = tokio::spawn(async move {
            let _ = serve_tls_with_limits(
                listener,
                acceptor,
                app,
                Duration::from_millis(120),
                Duration::from_secs(1),
                4,
            )
            .await;
        });

        let mut silent = tokio::net::TcpStream::connect(addr)
            .await
            .map_err(|e| e.to_string())?;
        let mut buf = [0u8; 32];
        let started = std::time::Instant::now();
        let res = tokio::time::timeout(Duration::from_secs(2), silent.read(&mut buf))
            .await
            .map_err(|_| String::from("stalled TLS handshake was not terminated"))?;
        let elapsed = started.elapsed();
        let _ = res;
        if std::env::var("AEP_SEC030_FAULT").ok().as_deref() == Some("1") {
            assert!(
                elapsed >= Duration::from_secs(5),
                "fault mode expected stalled TLS handshake without timeout"
            );
        }
        assert!(
            elapsed < Duration::from_secs(1),
            "TLS handshake timeout took too long: {elapsed:?}"
        );

        server.abort();
        Ok(())
    }
}
