// SPDX-License-Identifier: MIT

mod audit;
mod canonical_json;
mod config;
mod crypto;
mod evidence;
mod executor;
mod gatekeeper;
mod job_stream;
mod nonce;
mod pairing;
mod plan;
#[path = "metrics.rs"]
mod prom_metrics;
mod rate_limiter;
mod request_limiter;
mod server;
mod webhooks;

pub use config::Config;
pub use server::{AppState, router};

use std::sync::Arc;

pub async fn run() -> Result<(), String> {
    let env_filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| "clawmesh_worker=info,tower_http=info".into());

    let (otel_layer, otel_provider, otel_err) = match init_otel() {
        Ok((layer, provider)) => (layer, provider, None),
        Err(e) => (None, None, Some(e)),
    };

    use tracing_subscriber::prelude::*;
    tracing_subscriber::registry()
        .with(otel_layer)
        .with(tracing_subscriber::fmt::layer())
        .with(env_filter)
        .init();

    if let Some(e) = otel_err {
        tracing::warn!(error = %e, "opentelemetry init failed; continuing without OTEL export");
    }

    let config = Arc::new(Config::load().await.map_err(|e| e.to_string())?);
    config
        .validate_bind_address()
        .map_err(|e| format!("bind validation failed: {e}"))?;

    if config.nonce_ttl < config.timestamp_tolerance {
        tracing::warn!(
            nonce_ttl_seconds = config.nonce_ttl.as_secs(),
            timestamp_tolerance_seconds = config.timestamp_tolerance.as_secs(),
            "nonce_ttl is shorter than timestamp_tolerance; this can allow nonce reuse within the tolerance window"
        );
    }

    if config.metrics_enabled {
        prom_metrics::init_prometheus_recorder().map_err(|e| format!("metrics init: {e}"))?;
    }

    let state = AppState::new(config).await.map_err(|e| e.to_string())?;
    let audit = Arc::clone(&state.audit);

    // Hot-reload a safe subset of config fields on SIGHUP (Unix only).
    #[cfg(unix)]
    {
        let state = state.clone();
        tokio::spawn(async move {
            use tokio::signal::unix::{SignalKind, signal};

            let mut hup = match signal(SignalKind::hangup()) {
                Ok(s) => s,
                Err(e) => {
                    tracing::warn!(error = %e, "failed to install SIGHUP handler");
                    return;
                }
            };

            while hup.recv().await.is_some() {
                tracing::info!("received SIGHUP; reloading hot config");
                if let Err(e) = state.reload_hot_config().await {
                    tracing::warn!(error = %e, "hot config reload failed");
                }
            }
        });
    }

    let peer_count = state.peers.list().await.len();
    tracing::info!(
        version = env!("CARGO_PKG_VERSION"),
        bind = %state.config.bind,
        executor = ?state.config.executor,
        layer_c_enabled = state.config.layer_c_enabled,
        tls_enabled = state.config.tls_cert.is_some() && state.config.tls_key.is_some(),
        mtls_enabled = state.config.tls_client_ca.is_some(),
        metrics_enabled = state.config.metrics_enabled,
        evidence_retention_days = state.config.evidence_retention_days,
        audit_rotate_max_bytes = state.config.audit_rotate_max_bytes,
        audit_rotate_keep = state.config.audit_rotate_keep,
        max_request_body_bytes = state.config.max_request_body_bytes,
        peers = peer_count,
        "clawmesh worker starting"
    );

    // Verify audit integrity on startup. If tampering is detected we warn loudly and
    // append a signed audit record starting a new chain.
    if let Err(e) = state
        .audit
        .initialize_from_file(&state.identity.verifying_key, 10)
        .await
    {
        tracing::warn!(error = %e, "audit tail integrity verification failed on startup");
        state
            .audit
            .write(
                &state.identity.signing_key,
                None,
                "SYSTEM",
                "/startup",
                false,
                &format!("audit tail verification failed: {e}"),
            )
            .await;
    }

    server::serve_with_shutdown(state, shutdown_signal())
        .await
        .map_err(|e| e.to_string())?;

    // Best-effort fsync at shutdown to reduce the chance of losing the tail of the audit log.
    if let Err(e) = audit.flush().await {
        tracing::warn!(error = %e, "audit flush failed on shutdown");
    }

    if let Some(provider) = otel_provider
        && let Err(e) = provider.shutdown()
    {
        tracing::warn!(error = %e, "opentelemetry shutdown failed");
    }
    Ok(())
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        if let Ok(mut term) = signal(SignalKind::terminate()) {
            tokio::select! {
                _ = ctrl_c => {},
                _ = term.recv() => {},
            }
        } else {
            ctrl_c.await;
        }
    }

    #[cfg(not(unix))]
    {
        ctrl_c.await;
    }
}

type OtelLayer = tracing_opentelemetry::OpenTelemetryLayer<
    tracing_subscriber::Registry,
    opentelemetry_sdk::trace::SdkTracer,
>;

fn init_otel() -> Result<
    (
        Option<OtelLayer>,
        Option<opentelemetry_sdk::trace::SdkTracerProvider>,
    ),
    String,
> {
    use opentelemetry::KeyValue;
    use opentelemetry::trace::TracerProvider as _;
    use opentelemetry_otlp::{Protocol, WithExportConfig};
    use opentelemetry_sdk::Resource;

    let endpoint = std::env::var("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            std::env::var("OTEL_EXPORTER_OTLP_ENDPOINT")
                .ok()
                .filter(|s| !s.trim().is_empty())
        });

    let Some(raw_endpoint) = endpoint else {
        return Ok((None, None));
    };

    // Normalize common "base URL" endpoints like http://localhost:4318 into the
    // expected OTLP/HTTP traces endpoint /v1/traces.
    let endpoint = normalize_otlp_traces_endpoint(&raw_endpoint)?;

    opentelemetry::global::set_text_map_propagator(
        opentelemetry_sdk::propagation::TraceContextPropagator::new(),
    );

    let exporter = opentelemetry_otlp::SpanExporter::builder()
        .with_http()
        .with_protocol(Protocol::HttpBinary)
        .with_endpoint(endpoint)
        .with_timeout(std::time::Duration::from_secs(3))
        .build()
        .map_err(|e| format!("otlp span exporter init: {e}"))?;

    let provider = opentelemetry_sdk::trace::SdkTracerProvider::builder()
        .with_batch_exporter(exporter)
        .with_resource(
            Resource::builder_empty()
                .with_attributes([
                    KeyValue::new("service.name", "clawmesh-worker"),
                    KeyValue::new("service.version", env!("CARGO_PKG_VERSION")),
                ])
                .build(),
        )
        .build();

    opentelemetry::global::set_tracer_provider(provider.clone());
    let tracer = provider.tracer("clawmesh-worker");

    let layer = tracing_opentelemetry::layer::<tracing_subscriber::Registry>().with_tracer(tracer);
    Ok((Some(layer), Some(provider)))
}

fn normalize_otlp_traces_endpoint(raw: &str) -> Result<String, String> {
    let mut url =
        reqwest::Url::parse(raw).map_err(|e| format!("invalid OTLP endpoint URL: {e}"))?;
    match url.path() {
        "" | "/" => {
            url.set_path("/v1/traces");
        }
        "/v1/traces/" => {
            url.set_path("/v1/traces");
        }
        _ => {}
    }
    Ok(url.to_string())
}
