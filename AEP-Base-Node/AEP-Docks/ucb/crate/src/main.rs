//! AEP Universal Connect Bridge (UCB) - Rust binary entry point.

use aep_ucb::auth::bootstrap_auth;
use aep_ucb::bridge::UcbRuntime;
use aep_ucb::config::UcbConfig;
use aep_ucb::http::{build_router, AppState};
use clap::Parser;
use std::sync::Arc;
use tracing_subscriber::EnvFilter;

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
        serve_tls(listener, acceptor, app).await?;
    } else {
        eprintln!("AEP Universal Connect Bridge (UCB) listening on http://{addr} [rust]");
        eprintln!(
            "Secured dock: foreign ingress + internet egress only (no internal lattice attach)"
        );
        axum::serve(listener, app).await?;
    }
    Ok(())
}

async fn serve_tls(
    listener: tokio::net::TcpListener,
    acceptor: tokio_rustls::TlsAcceptor,
    app: axum::Router,
) -> std::io::Result<()> {
    use hyper::body::Incoming;
    use hyper_util::rt::TokioIo;
    use tower::ServiceExt;

    loop {
        let (stream, _) = listener.accept().await?;
        let acceptor = acceptor.clone();
        let router = app.clone();
        tokio::spawn(async move {
            let Ok(tls_stream) = acceptor.accept(stream).await else {
                return;
            };
            let peer_fp = tls_stream
                .get_ref()
                .1
                .peer_certificates()
                .and_then(aep_ucb::tls::peer_cert_sha256_hex)
                .map(aep_ucb::tls::PeerCertFingerprint);
            let io = TokioIo::new(tls_stream);
            let svc = hyper::service::service_fn(move |mut req: hyper::Request<Incoming>| {
                let router = router.clone();
                let peer_fp = peer_fp.clone();
                async move {
                    if let Some(fp) = peer_fp {
                        req.extensions_mut().insert(fp);
                    }
                    router.oneshot(req).await
                }
            });
            let _ = hyper::server::conn::http1::Builder::new()
                .serve_connection(io, svc)
                .await;
        });
    }
}
