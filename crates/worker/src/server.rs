// SPDX-License-Identifier: MIT

use std::pin::Pin;
use std::task::{Context, Poll};
use std::{sync::Arc, time::Duration as StdDuration};

use axum::body::{Body, Bytes};
use axum::extract::{ConnectInfo, MatchedPath, Path, Query, Request, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, Uri};
use axum::middleware::{self, Next};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use base64::Engine as _;
use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use std::time::SystemTime;
use time::OffsetDateTime;
use tokio_stream::StreamExt;
use tokio_stream::wrappers::BroadcastStream;
use tracing::Instrument;
use uuid::Uuid;

use clawmesh_types::{Action, CommitRequest, JobResult, JobStatus, PlanRequest, PlanResponse};

use crate::audit::AuditLog;
use crate::config::{Config, HotReloadableConfig};
use crate::crypto::{DeviceIdentity, fingerprint_for_key};
use crate::evidence::{EvidenceRecord, EvidenceStore};
use crate::executor::execute_actions;
use crate::gatekeeper;
use crate::nonce::NonceStore;
use crate::pairing::{
    PeerEntry, PeersStore, PendingPair, PendingPairs, fingerprint_for_public_key_hex,
};
use crate::plan::PlanStore;
use crate::rate_limiter::PairRateLimiter;
use crate::request_limiter::FingerprintRateLimiter;
use crate::webhooks::{
    RegisterWebhookRequest, RegisterWebhookResponse, WebhookInfo, WebhookManager,
};

const HEADER_FP: &str = "X-ClawMesh-Fingerprint";
const HEADER_TS: &str = "X-ClawMesh-Timestamp";
const HEADER_NONCE: &str = "X-ClawMesh-Nonce";
const HEADER_SIG: &str = "X-ClawMesh-Signature";
const HEADER_CLOCK_SKEW_WARNING: &str = "X-ClawMesh-Clock-Skew-Warning";

#[derive(Clone)]
pub struct AppState {
    pub config: Arc<Config>,
    pub hot_config: Arc<arc_swap::ArcSwap<HotReloadableConfig>>,
    pub identity: Arc<DeviceIdentity>,
    pub peers: Arc<PeersStore>,
    pub pending_pairs: Arc<PendingPairs>,
    pub pair_rate_limiter: Arc<PairRateLimiter>,
    pub fingerprint_rate_limiter: Arc<FingerprintRateLimiter>,
    pub nonces: Arc<NonceStore>,
    pub plans: Arc<PlanStore>,
    pub evidence: Arc<EvidenceStore>,
    pub audit: Arc<AuditLog>,
    pub browser_pool: Option<Arc<crate::executor::BrowserPool>>,
    pub webhooks: Option<WebhookManager>,
    pub job_streams: Arc<crate::job_stream::JobStreams>,
}

impl AppState {
    pub async fn new(config: Arc<Config>) -> Result<Self, String> {
        let hot_config = Arc::new(arc_swap::ArcSwap::from_pointee(
            HotReloadableConfig::from_config(config.as_ref()),
        ));

        let identity = DeviceIdentity::load_or_generate(
            &config.key_file,
            &config.public_key_file,
            config.key_passphrase.as_deref(),
            config.require_key_encryption,
        )
        .await
        .map_err(|e| format!("key load: {e}"))?;

        let identity = Arc::new(identity);

        let peers = PeersStore::load(config.peers_file.clone(), Arc::clone(&identity))
            .await
            .map_err(|e| format!("peers load: {e}"))?;

        let pending_pairs = Arc::new(PendingPairs::new(config.pair_pending_capacity));

        let nonces = Arc::new(NonceStore::new(config.nonce_ttl));
        let mut nonce_cleanup_interval = config
            .nonce_ttl
            .checked_div(5)
            .unwrap_or_else(|| StdDuration::from_secs(1));
        if nonce_cleanup_interval < StdDuration::from_secs(1) {
            nonce_cleanup_interval = StdDuration::from_secs(1);
        }
        NonceStore::spawn_cleanup(Arc::clone(&nonces), nonce_cleanup_interval);

        let pair_rate_limiter = Arc::new(PairRateLimiter::new(
            config.pair_rate_limit_capacity,
            config.pair_rate_limit_window,
        ));
        let pair_cleanup_interval =
            std::cmp::max(config.pair_rate_limit_window, StdDuration::from_secs(1));
        PairRateLimiter::spawn_cleanup(Arc::clone(&pair_rate_limiter), pair_cleanup_interval);

        let fingerprint_rate_limiter = Arc::new(FingerprintRateLimiter::new(
            config.fingerprint_rate_limit_capacity,
            config.fingerprint_rate_limit_window,
        ));
        let fingerprint_cleanup_interval = std::cmp::max(
            config.fingerprint_rate_limit_window,
            StdDuration::from_secs(1),
        );
        FingerprintRateLimiter::spawn_cleanup(
            Arc::clone(&fingerprint_rate_limiter),
            fingerprint_cleanup_interval,
        );

        let plans = Arc::new(PlanStore::new(config.plan_ttl));
        let mut plan_cleanup_interval = config
            .plan_ttl
            .checked_div(5)
            .unwrap_or_else(|| StdDuration::from_secs(1));
        if plan_cleanup_interval < StdDuration::from_secs(1) {
            plan_cleanup_interval = StdDuration::from_secs(1);
        }
        PlanStore::spawn_cleanup(Arc::clone(&plans), plan_cleanup_interval);

        let evidence = Arc::new(EvidenceStore::new(
            config.evidence_dir.clone(),
            config.evidence_compress_after_bytes,
        ));
        evidence.set_retention_days(config.evidence_retention_days);
        evidence.set_max_records_per_job(config.max_evidence_records_per_job);
        EvidenceStore::spawn_maintenance(Arc::clone(&evidence), StdDuration::from_secs(60 * 60));

        let audit = Arc::new(AuditLog::new(
            config.audit_log_file.clone(),
            config.audit_rotate_max_bytes,
            config.audit_rotate_keep,
        ));

        let job_streams = Arc::new(crate::job_stream::JobStreams::new(StdDuration::from_secs(
            10 * 60,
        )));

        let browser_pool = match config.executor {
            crate::config::ExecutorMode::PlaywrightNode => {
                Some(crate::executor::BrowserPool::new(config.clone()).await?)
            }
            crate::config::ExecutorMode::Mock => None,
        };

        let webhooks = if config.webhooks_enabled {
            Some(
                WebhookManager::new(
                    Arc::clone(&identity),
                    crate::webhooks::WebhookPolicy {
                        allowed_url_prefixes: config.webhooks_allowed_url_prefixes.clone(),
                    },
                    config.webhooks_file.clone(),
                )
                .await?,
            )
        } else {
            None
        };

        Ok(Self {
            config: config.clone(),
            hot_config,
            identity,
            peers: Arc::new(peers),
            pending_pairs,
            pair_rate_limiter,
            fingerprint_rate_limiter,
            nonces,
            plans,
            evidence,
            audit,
            browser_pool,
            webhooks,
            job_streams,
        })
    }

    pub async fn reload_hot_config(&self) -> Result<(), String> {
        let before = self.hot_config.load_full();

        let new_config = Config::load_from_home_dir(self.config.home_dir.clone())
            .await
            .map_err(|e| e.to_string())?;

        // Non-hot-reloadable fields: warn when config.yml attempts to change them.
        if new_config.bind != self.config.bind {
            tracing::warn!(
                old = %self.config.bind,
                new = %new_config.bind,
                "config reload ignored: bind cannot be hot-reloaded"
            );
        }
        if new_config.tls_cert != self.config.tls_cert || new_config.tls_key != self.config.tls_key
        {
            tracing::warn!("config reload ignored: tls_cert/tls_key cannot be hot-reloaded");
        }
        if new_config.tls_client_ca != self.config.tls_client_ca {
            tracing::warn!("config reload ignored: tls_client_ca cannot be hot-reloaded");
        }
        if new_config.executor != self.config.executor {
            tracing::warn!("config reload ignored: executor cannot be hot-reloaded");
        }

        let hot = HotReloadableConfig::from_config(&new_config);
        self.hot_config.store(Arc::new(hot.clone()));

        // Apply hot updates to stateful components.
        self.pair_rate_limiter
            .update_limits(hot.pair_rate_limit_capacity, hot.pair_rate_limit_window);
        self.fingerprint_rate_limiter.update_limits(
            hot.fingerprint_rate_limit_capacity,
            hot.fingerprint_rate_limit_window,
        );
        self.evidence
            .set_retention_days(hot.evidence_retention_days);
        self.audit
            .update_rotation(hot.audit_rotate_max_bytes, hot.audit_rotate_keep);

        // Allow enabling metrics at runtime.
        if hot.metrics_enabled
            && !before.metrics_enabled
            && let Err(e) = crate::prom_metrics::init_prometheus_recorder()
        {
            tracing::warn!(error = %e, "metrics recorder init failed on hot reload");
        }

        tracing::info!(
            pair_rate_limit_capacity = hot.pair_rate_limit_capacity,
            pair_rate_limit_window_seconds = hot.pair_rate_limit_window.as_secs(),
            fingerprint_rate_limit_capacity = hot.fingerprint_rate_limit_capacity,
            fingerprint_rate_limit_window_seconds = hot.fingerprint_rate_limit_window.as_secs(),
            evidence_retention_days = hot.evidence_retention_days,
            audit_rotate_max_bytes = hot.audit_rotate_max_bytes,
            audit_rotate_keep = hot.audit_rotate_keep,
            layer_c_enabled = hot.layer_c_enabled,
            metrics_enabled = hot.metrics_enabled,
            max_request_body_bytes = hot.max_request_body_bytes,
            "hot config reloaded"
        );

        Ok(())
    }

    async fn verifying_key_for_fingerprint(
        &self,
        fingerprint: &str,
    ) -> Result<VerifyingKey, AppError> {
        if fingerprint == self.identity.fingerprint {
            return Ok(self.identity.verifying_key);
        }
        self.peers
            .get_verifying_key(fingerprint)
            .await
            .ok_or_else(|| AppError::unauthorized_code("DEVICE_NOT_PAIRED", "device not paired"))
    }

    async fn verify_signed(
        &self,
        headers: &HeaderMap,
        method: &Method,
        uri: &Uri,
        body: &[u8],
    ) -> Result<AuthContext, AppError> {
        let signed = SignedHeaders::parse(headers)?;
        let content_type = match headers.get(axum::http::header::CONTENT_TYPE) {
            Some(v) => v.to_str().map_err(|_| {
                AppError::unauthorized_code("CONTENT_TYPE_INVALID", "invalid Content-Type header")
            })?,
            None => "",
        };
        let is_local = signed.fingerprint == self.identity.fingerprint;
        let verifying_key = self
            .verifying_key_for_fingerprint(&signed.fingerprint)
            .await?;

        let clock_skew_warning_ms = self.verify_signature_message(
            &signed,
            method,
            uri,
            body,
            content_type,
            &verifying_key,
        )?;

        if !self
            .fingerprint_rate_limiter
            .try_acquire(&signed.fingerprint)
            .await
        {
            return Err(AppError::too_many_requests_code(
                "FINGERPRINT_RATE_LIMITED",
                "request rate limit exceeded",
            ));
        }

        self.store_nonce(&signed)?;

        Ok(AuthContext {
            fingerprint: signed.fingerprint,
            is_local,
            clock_skew_warning_ms,
        })
    }

    async fn verify_pending_pair(
        &self,
        headers: &HeaderMap,
        method: &Method,
        uri: &Uri,
        body: &[u8],
    ) -> Result<(String, PendingPair, Option<i64>), AppError> {
        let signed = SignedHeaders::parse(headers)?;
        let content_type = match headers.get(axum::http::header::CONTENT_TYPE) {
            Some(v) => v.to_str().map_err(|_| {
                AppError::unauthorized_code("CONTENT_TYPE_INVALID", "invalid Content-Type header")
            })?,
            None => "",
        };
        let verifying_key = self
            .pending_pairs
            .peek_key(&signed.fingerprint)
            .ok_or_else(|| {
                AppError::unauthorized_code(
                    "PENDING_PAIR_NOT_FOUND",
                    "no pending pair request for fingerprint",
                )
            })?;

        let derived_fp = fingerprint_for_key(&verifying_key);
        if derived_fp != signed.fingerprint {
            return Err(AppError::unauthorized_code(
                "FINGERPRINT_MISMATCH",
                "fingerprint mismatch for pending pair request",
            ));
        }
        let clock_skew_warning_ms = self.verify_signature_message(
            &signed,
            method,
            uri,
            body,
            content_type,
            &verifying_key,
        )?;
        self.store_nonce(&signed)?;

        let pending = self
            .pending_pairs
            .take_if_valid(&signed.fingerprint)
            .ok_or_else(|| {
                AppError::unauthorized_code("PENDING_PAIR_EXPIRED", "pending pair request expired")
            })?;

        Ok((signed.fingerprint, pending, clock_skew_warning_ms))
    }

    fn verify_signature_message(
        &self,
        signed: &SignedHeaders,
        method: &Method,
        uri: &Uri,
        body: &[u8],
        content_type: &str,
        verifying_key: &VerifyingKey,
    ) -> Result<Option<i64>, AppError> {
        let parsed_ts = OffsetDateTime::parse(
            &signed.timestamp,
            &time::format_description::well_known::Rfc3339,
        )
        .map_err(|_| AppError::unauthorized_code("TIMESTAMP_INVALID", "invalid timestamp"))?;

        let now = OffsetDateTime::now_utc();
        let diff = if now >= parsed_ts {
            now - parsed_ts
        } else {
            parsed_ts - now
        };
        let tolerance = time::Duration::seconds(self.config.timestamp_tolerance.as_secs() as i64);
        if diff > tolerance {
            return Err(AppError::unauthorized_code(
                "TIMESTAMP_OUT_OF_TOLERANCE",
                "timestamp outside tolerance window",
            ));
        }
        let clock_skew_warning_ms = {
            let tol_ms = tolerance.whole_milliseconds();
            let diff_ms = diff.whole_milliseconds();
            let warn_min = tol_ms.saturating_mul(8).saturating_div(10);
            if tol_ms > 0 && diff_ms >= warn_min {
                i64::try_from(diff_ms).ok()
            } else {
                None
            }
        };

        let _ = Uuid::parse_str(&signed.nonce)
            .map_err(|_| AppError::unauthorized_code("NONCE_INVALID", "invalid nonce"))?;
        let signature = decode_signature(&signed.signature_b64)?;

        let path = uri
            .path_and_query()
            .map(|pq| pq.as_str())
            .unwrap_or_else(|| uri.path());
        let message = clawmesh_types::signing_message(
            method.as_str(),
            path,
            &signed.timestamp,
            &signed.nonce,
            content_type,
            body,
        );

        if !crate::crypto::DeviceIdentity::verify(verifying_key, &message, &signature) {
            return Err(AppError::unauthorized_code(
                "SIGNATURE_INVALID",
                "signature verification failed",
            ));
        }

        Ok(clock_skew_warning_ms)
    }

    fn store_nonce(&self, signed: &SignedHeaders) -> Result<(), AppError> {
        self.nonces
            .check_and_store(&signed.fingerprint, &signed.nonce)
            .map_err(|e| AppError::unauthorized_code("NONCE_REUSED", &e))
    }
}

#[derive(Debug, Clone)]
struct SignedHeaders {
    fingerprint: String,
    timestamp: String,
    nonce: String,
    signature_b64: String,
}

impl SignedHeaders {
    fn parse(headers: &HeaderMap) -> Result<Self, AppError> {
        let fingerprint = header_str(headers, HEADER_FP)?;
        let timestamp = header_str(headers, HEADER_TS)?;
        let nonce = header_str(headers, HEADER_NONCE)?;
        if nonce.len() > 64 {
            return Err(AppError::unauthorized_code(
                "NONCE_INVALID",
                "nonce too long",
            ));
        }
        let signature_b64 = header_str(headers, HEADER_SIG)?;
        Ok(Self {
            fingerprint,
            timestamp,
            nonce,
            signature_b64,
        })
    }
}

#[derive(Debug, Clone)]
struct AuthContext {
    fingerprint: String,
    is_local: bool,
    clock_skew_warning_ms: Option<i64>,
}

fn clock_skew_warning_headers(auth: &AuthContext) -> HeaderMap {
    let mut headers = HeaderMap::new();
    if let Some(ms) = auth.clock_skew_warning_ms
        && let Ok(value) = HeaderValue::from_str(&ms.to_string())
    {
        headers.insert(HEADER_CLOCK_SKEW_WARNING, value);
    }
    headers
}

pub async fn serve_with_shutdown(
    state: AppState,
    shutdown: impl std::future::Future<Output = ()> + Send + 'static,
) -> Result<(), String> {
    let router = router(state.clone());
    let bind_addr = resolve_bind_address(&state.config.bind).map_err(|e| e.to_string())?;
    if let (Some(cert), Some(key)) = (
        state.config.tls_cert.as_ref(),
        state.config.tls_key.as_ref(),
    ) {
        let tls_config = match state.config.tls_client_ca.as_ref() {
            Some(client_ca) => rustls_mtls_config_from_pem_files(cert, key, client_ca).await?,
            None => axum_server::tls_rustls::RustlsConfig::from_pem_file(cert, key)
                .await
                .map_err(|e| e.to_string())?,
        };
        let handle = axum_server::Handle::new();
        let shutdown_handle = handle.clone();
        tokio::spawn(async move {
            shutdown.await;
            shutdown_handle.graceful_shutdown(None);
        });

        axum_server::bind_rustls(bind_addr, tls_config)
            .handle(handle)
            .serve(router.into_make_service_with_connect_info::<std::net::SocketAddr>())
            .await
            .map_err(|e| e.to_string())
    } else {
        let listener = tokio::net::TcpListener::bind(bind_addr)
            .await
            .map_err(|e| e.to_string())?;
        axum::serve(
            listener,
            router.into_make_service_with_connect_info::<std::net::SocketAddr>(),
        )
        .with_graceful_shutdown(shutdown)
        .await
        .map_err(|e| e.to_string())
    }
}

pub fn router(state: AppState) -> Router {
    let mut router = Router::new()
        .route("/health", get(health))
        .route("/pair", post(pair))
        .route("/pair/confirm", post(pair_confirm))
        .route("/devices", get(devices))
        .route("/device/:fingerprint", delete(device_revoke))
        .route("/key/rotate", post(key_rotate))
        .route("/webhooks", post(webhooks_register).get(webhooks_list))
        .route("/webhooks/:id", delete(webhooks_delete))
        .route("/jobs", get(jobs_list))
        .route("/job/plan", post(job_plan))
        .route("/job/commit", post(job_commit))
        .route("/job/:id/stream", get(job_stream))
        .route("/job/:id/evidence", get(job_evidence))
        .route("/job/:id/screenshot", get(job_screenshot))
        .route("/audit", get(audit_tail))
        .route("/metrics", get(metrics));

    if let Some(dir) = state.config.web_ui_dir.clone() {
        use tower_http::services::{ServeDir, ServeFile};

        let index = dir.join("index.html");
        let svc = ServeDir::new(dir)
            .append_index_html_on_directories(true)
            .not_found_service(ServeFile::new(index));
        router = router.nest_service("/ui", svc);
    }

    let body_limit_layer =
        middleware::from_fn_with_state(state.clone(), enforce_request_body_limit);

    router
        .with_state(state)
        .layer(body_limit_layer)
        .route_layer(middleware::from_fn(observe_requests))
}

async fn enforce_request_body_limit(
    State(state): State<AppState>,
    req: Request,
    next: Next,
) -> Response {
    let max = state.hot_config.load().max_request_body_bytes;

    if let Some(raw_len) = req.headers().get(axum::http::header::CONTENT_LENGTH)
        && let Ok(s) = raw_len.to_str()
        && let Ok(len) = s.parse::<u64>()
        && len > max as u64
    {
        return AppError::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            "BODY_TOO_LARGE",
            "request body too large",
        )
        .into_response();
    }

    // Buffer the request body with a dynamic limit so we can return a stable 413 instead of a
    // downstream extractor error. This also supports hot-reloading `max_request_body_bytes`.
    let (parts, body) = req.into_parts();
    let bytes = match axum::body::to_bytes(body, max).await {
        Ok(bytes) => bytes,
        Err(_) => {
            return AppError::new(
                StatusCode::PAYLOAD_TOO_LARGE,
                "BODY_TOO_LARGE",
                "request body too large",
            )
            .into_response();
        }
    };
    let req = Request::from_parts(parts, Body::from(bytes));
    next.run(req).await
}

async fn observe_requests(req: Request, next: Next) -> Response {
    let method = req.method().to_string();
    let matched_path = req
        .extensions()
        .get::<MatchedPath>()
        .map(|m| m.as_str().to_string())
        .unwrap_or_else(|| req.uri().path().to_string());
    let fingerprint = req
        .headers()
        .get(HEADER_FP)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("-")
        .to_string();

    let started = std::time::Instant::now();
    let resp = next.run(req).await;
    let status_u16 = resp.status().as_u16();
    let elapsed = started.elapsed();

    metrics::counter!(
        "clawmesh_requests_total",
        "method" => method.clone(),
        "path" => matched_path.clone(),
        "status" => status_u16.to_string(),
    )
    .increment(1);
    metrics::histogram!(
        "clawmesh_request_duration_seconds",
        "method" => method.clone(),
        "path" => matched_path.clone(),
    )
    .record(elapsed.as_secs_f64());

    tracing::info!(
        method = %method,
        path = %matched_path,
        fingerprint = %fingerprint,
        status = status_u16,
        elapsed_ms = elapsed.as_millis() as u64,
        "request completed"
    );
    resp
}

#[derive(Debug, Serialize)]
struct JobListItem {
    job_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    updated_at: Option<String>,
}

async fn jobs_list(
    State(state): State<AppState>,
    headers: HeaderMap,
    uri: Uri,
) -> Result<(HeaderMap, Json<Vec<JobListItem>>), AppError> {
    let auth = state
        .verify_signed(&headers, &Method::GET, &uri, &[])
        .await?;

    let mut rows: Vec<(u64, JobListItem)> = Vec::new();
    let mut rd = tokio::fs::read_dir(&state.config.evidence_dir)
        .await
        .map_err(|e| AppError::internal(&format!("read evidence dir: {e}")))?;

    while let Ok(Some(entry)) = rd.next_entry().await {
        let ty = match entry.file_type().await {
            Ok(ty) => ty,
            Err(_) => continue,
        };
        if !ty.is_file() {
            continue;
        }

        let Some(name) = entry.file_name().to_str().map(|s| s.to_string()) else {
            continue;
        };
        let job_id = if let Some(raw) = name.strip_suffix(".jsonl.gz") {
            raw
        } else if let Some(raw) = name.strip_suffix(".jsonl") {
            raw
        } else {
            continue;
        };

        let Some(uuid_raw) = job_id.strip_prefix("job_") else {
            continue;
        };
        if Uuid::parse_str(uuid_raw).is_err() {
            continue;
        }

        let (modified_secs, updated_at) = entry
            .metadata()
            .await
            .ok()
            .and_then(|m| m.modified().ok())
            .and_then(|t| {
                let d = t.duration_since(SystemTime::UNIX_EPOCH).ok()?;
                let dt = OffsetDateTime::from_unix_timestamp(d.as_secs() as i64).ok()?;
                let s = dt
                    .format(&time::format_description::well_known::Rfc3339)
                    .ok()?;
                Some((d.as_secs(), s))
            })
            .map(|(secs, s)| (secs, Some(s)))
            .unwrap_or((0, None));

        rows.push((
            modified_secs,
            JobListItem {
                job_id: job_id.to_string(),
                updated_at,
            },
        ));
    }

    rows.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.job_id.cmp(&b.1.job_id)));
    let out: Vec<JobListItem> = rows.into_iter().map(|(_, row)| row).collect();
    Ok((clock_skew_warning_headers(&auth), Json(out)))
}

async fn rustls_mtls_config_from_pem_files(
    cert_path: &std::path::Path,
    key_path: &std::path::Path,
    client_ca_path: &std::path::Path,
) -> Result<axum_server::tls_rustls::RustlsConfig, String> {
    use rustls::pki_types::PrivateKeyDer;
    use rustls_pemfile::Item;

    let cert_bytes = tokio::fs::read(cert_path)
        .await
        .map_err(|e| format!("read tls_cert: {e}"))?;
    let key_bytes = tokio::fs::read(key_path)
        .await
        .map_err(|e| format!("read tls_key: {e}"))?;
    let ca_bytes = tokio::fs::read(client_ca_path)
        .await
        .map_err(|e| format!("read tls_client_ca: {e}"))?;

    let mut cert_cursor = cert_bytes.as_slice();
    let cert_chain: Vec<rustls::pki_types::CertificateDer<'static>> =
        rustls_pemfile::certs(&mut cert_cursor)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| format!("parse tls_cert: {e}"))?;
    if cert_chain.is_empty() {
        return Err("tls_cert contains no certificates".to_string());
    }

    // Scan the entire key PEM file to match axum-server's behavior and avoid
    // accidentally accepting unexpected key layouts.
    let mut key_cursor = key_bytes.as_slice();
    let mut key_vec: Vec<Vec<u8>> = rustls_pemfile::read_all(&mut key_cursor)
        .filter_map(|i| match i.ok()? {
            Item::Sec1Key(key) => Some(key.secret_sec1_der().to_vec()),
            Item::Pkcs1Key(key) => Some(key.secret_pkcs1_der().to_vec()),
            Item::Pkcs8Key(key) => Some(key.secret_pkcs8_der().to_vec()),
            _ => None,
        })
        .collect();
    if key_vec.len() != 1 {
        return Err("tls_key must contain exactly one private key".to_string());
    }
    let key_der = PrivateKeyDer::try_from(key_vec.pop().unwrap())
        .map_err(|_| "invalid tls_key private key".to_string())?;

    let mut ca_cursor = ca_bytes.as_slice();
    let ca_certs: Vec<rustls::pki_types::CertificateDer<'static>> =
        rustls_pemfile::certs(&mut ca_cursor)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| format!("parse tls_client_ca: {e}"))?;

    let mut roots = rustls::RootCertStore::empty();
    let (added, ignored) = roots.add_parsable_certificates(ca_certs);
    if added == 0 {
        return Err("tls_client_ca contains no valid CA certificates".to_string());
    }
    if ignored > 0 {
        tracing::warn!(ignored, "ignored invalid certificates in tls_client_ca");
    }

    let verifier = rustls::server::WebPkiClientVerifier::builder(std::sync::Arc::new(roots))
        .build()
        .map_err(|e| format!("build client verifier: {e}"))?;

    let mut server_config = rustls::ServerConfig::builder()
        .with_client_cert_verifier(verifier)
        .with_single_cert(cert_chain, key_der)
        .map_err(|e| format!("build rustls config: {e}"))?;

    server_config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(axum_server::tls_rustls::RustlsConfig::from_config(
        std::sync::Arc::new(server_config),
    ))
}

#[derive(Debug, Deserialize)]
struct HealthQuery {
    deep: Option<String>,
}

async fn health(State(state): State<AppState>, Query(q): Query<HealthQuery>) -> impl IntoResponse {
    #[derive(Serialize)]
    struct HealthCheck {
        name: String,
        ok: bool,
        #[serde(skip_serializing_if = "Option::is_none")]
        message: Option<String>,
    }

    #[derive(Serialize)]
    struct Health {
        ok: bool,
        version: String,
        fingerprint: String,
        bind: String,
        executor: String,
        layer_c_enabled: bool,
        tls_enabled: bool,
        mtls_enabled: bool,
        #[serde(skip_serializing_if = "Option::is_none")]
        checks: Option<Vec<HealthCheck>>,
    }

    let deep = q
        .deep
        .as_deref()
        .map(|raw| {
            matches!(
                raw.trim().to_ascii_lowercase().as_str(),
                "1" | "true" | "yes" | "y" | "on"
            )
        })
        .unwrap_or(false);

    let mut checks: Vec<HealthCheck> = Vec::new();
    if deep {
        // Evidence dir: must be writable.
        let ev_ok = tokio::fs::create_dir_all(&state.config.evidence_dir)
            .await
            .is_ok();
        if !ev_ok {
            checks.push(HealthCheck {
                name: "evidence_dir_writable".to_string(),
                ok: false,
                message: Some("failed to create/open evidence dir".to_string()),
            });
        } else {
            let probe = state
                .config
                .evidence_dir
                .join(format!(".healthcheck-{}", Uuid::new_v4()));
            let write_ok = tokio::fs::write(&probe, b"").await.is_ok();
            let _ = tokio::fs::remove_file(&probe).await;
            checks.push(HealthCheck {
                name: "evidence_dir_writable".to_string(),
                ok: write_ok,
                message: (!write_ok)
                    .then_some("failed to write probe file in evidence dir".to_string()),
            });
        }

        // Audit file: must be appendable.
        let audit_ok = tokio::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&state.config.audit_log_file)
            .await
            .is_ok();
        checks.push(HealthCheck {
            name: "audit_log_appendable".to_string(),
            ok: audit_ok,
            message: (!audit_ok).then_some("failed to open audit log file for append".to_string()),
        });

        // Audit tail integrity: verify the last signed hash-chain suffix.
        let tail_ok = state
            .audit
            .verify_tail(&state.identity.verifying_key, 10)
            .await;
        match tail_ok {
            Ok(Some(_)) => checks.push(HealthCheck {
                name: "audit_tail_integrity".to_string(),
                ok: true,
                message: None,
            }),
            Ok(None) => checks.push(HealthCheck {
                name: "audit_tail_integrity".to_string(),
                ok: true,
                message: Some("no signed audit entries yet".to_string()),
            }),
            Err(e) => checks.push(HealthCheck {
                name: "audit_tail_integrity".to_string(),
                ok: false,
                message: Some(e),
            }),
        }

        // Key file: must be readable.
        let key_ok = tokio::fs::read(&state.config.key_file).await.is_ok();
        checks.push(HealthCheck {
            name: "key_file_readable".to_string(),
            ok: key_ok,
            message: (!key_ok).then_some("failed to read key.json".to_string()),
        });

        // Peers file: must parse (schema-valid).
        let peers_ok = state.peers.validate_on_disk().await.is_ok();
        checks.push(HealthCheck {
            name: "peers_file_parseable".to_string(),
            ok: peers_ok,
            message: (!peers_ok).then_some("failed to parse peers.yml".to_string()),
        });

        // Webhooks file: must parse (if webhooks are enabled).
        if state.config.webhooks_enabled {
            let path = &state.config.webhooks_file;
            let exists = tokio::fs::try_exists(path).await.unwrap_or(false);
            if !exists {
                checks.push(HealthCheck {
                    name: "webhooks_file_parseable".to_string(),
                    ok: true,
                    message: Some(
                        "webhooks file missing (no persisted registrations yet)".to_string(),
                    ),
                });
            } else {
                let ok = match tokio::fs::read_to_string(path).await {
                    Ok(raw) => match serde_json::from_str::<serde_json::Value>(&raw) {
                        Ok(v) => v
                            .get("version")
                            .and_then(|v| v.as_u64())
                            .map(|ver| ver == 1)
                            .unwrap_or(true),
                        Err(_) => false,
                    },
                    Err(_) => false,
                };
                checks.push(HealthCheck {
                    name: "webhooks_file_parseable".to_string(),
                    ok,
                    message: (!ok).then_some("failed to parse webhooks.json".to_string()),
                });
            }
        }
    }

    let ok = if deep {
        checks.iter().all(|c| c.ok)
    } else {
        true
    };

    let hot = state.hot_config.load();

    Json(Health {
        ok,
        version: env!("CARGO_PKG_VERSION").to_string(),
        fingerprint: state.identity.fingerprint.clone(),
        bind: state.config.bind.clone(),
        executor: match state.config.executor {
            crate::config::ExecutorMode::Mock => "mock".to_string(),
            crate::config::ExecutorMode::PlaywrightNode => "playwright".to_string(),
        },
        layer_c_enabled: hot.layer_c_enabled,
        tls_enabled: state.config.tls_cert.is_some() && state.config.tls_key.is_some(),
        mtls_enabled: state.config.tls_client_ca.is_some(),
        checks: deep.then_some(checks),
    })
}

async fn metrics(State(state): State<AppState>) -> impl IntoResponse {
    if !state.hot_config.load().metrics_enabled {
        return (StatusCode::NOT_FOUND, "metrics disabled").into_response();
    }

    let peers_count = state.peers.list().await.len() as f64;
    metrics::gauge!("clawmesh_peers_count").set(peers_count);

    let pending_pairs = state.pending_pairs.len() as f64;
    metrics::gauge!("clawmesh_pending_pairs_count").set(pending_pairs);

    let evidence_files = match count_evidence_job_files(&state.config.evidence_dir).await {
        Ok(n) => n as f64,
        Err(e) => {
            tracing::warn!(error = %e, "failed to count evidence files");
            0.0
        }
    };
    metrics::gauge!("clawmesh_evidence_files_total").set(evidence_files);

    metrics::gauge!("clawmesh_audit_entries_on_disk_total").set(state.audit.entry_count() as f64);

    let Some(body) = crate::prom_metrics::render_prometheus() else {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            "metrics recorder not initialized",
        )
            .into_response();
    };

    let mut headers = HeaderMap::new();
    headers.insert(
        axum::http::header::CONTENT_TYPE,
        "text/plain; version=0.0.4".parse().unwrap(),
    );
    (StatusCode::OK, headers, body).into_response()
}

async fn count_evidence_job_files(dir: &std::path::Path) -> Result<usize, String> {
    let mut count = 0usize;
    let mut rd = match tokio::fs::read_dir(dir).await {
        Ok(rd) => rd,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        Err(e) => return Err(e.to_string()),
    };
    while let Ok(Some(ent)) = rd.next_entry().await {
        let path = ent.path();
        if path.is_dir() {
            continue;
        }
        let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        if name.ends_with(".jsonl") || name.ends_with(".jsonl.gz") {
            count += 1;
        }
    }
    Ok(count)
}

#[derive(Debug, Deserialize)]
struct PairRequestBody {
    device_name: String,
    public_key: String,
}

#[derive(Debug, Deserialize)]
struct PairConfirmSecretBody {
    device_name: String,
    public_key: String,
    pair_challenge: String,
    pair_challenge_hmac_b64: String,
}

#[derive(Debug, Serialize)]
struct PairResponseBody {
    our_device_name: String,
    our_public_key: String,
    our_fingerprint: String,
    their_fingerprint: String,
    expires_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pair_challenge: Option<String>,
}

const PAIR_CHALLENGE_PREFIX: &str = "clawmesh_pair_v1";

fn new_pair_challenge(our_fp: &str, their_fp: &str) -> String {
    let ts = OffsetDateTime::now_utc()
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_string());
    let nonce = Uuid::new_v4().to_string();
    format!("{PAIR_CHALLENGE_PREFIX}|{our_fp}|{their_fp}|{ts}|{nonce}")
}

fn verify_pair_challenge(challenge: &str, our_fp: &str, their_fp: &str) -> Result<(), AppError> {
    let parts: Vec<&str> = challenge.split('|').collect();
    if parts.len() != 5 || parts[0] != PAIR_CHALLENGE_PREFIX {
        return Err(AppError::unauthorized_code(
            "PAIR_CHALLENGE_INVALID",
            "invalid pair challenge",
        ));
    }
    if parts[1] != our_fp || parts[2] != their_fp {
        return Err(AppError::unauthorized_code(
            "PAIR_CHALLENGE_INVALID",
            "pair challenge fingerprint mismatch",
        ));
    }
    let ts = OffsetDateTime::parse(parts[3], &time::format_description::well_known::Rfc3339)
        .map_err(|_| {
            AppError::unauthorized_code("PAIR_CHALLENGE_INVALID", "invalid pair challenge")
        })?;
    let now = OffsetDateTime::now_utc();
    let diff = if now >= ts { now - ts } else { ts - now };
    if diff > time::Duration::minutes(10) {
        return Err(AppError::unauthorized_code(
            "PAIR_CHALLENGE_EXPIRED",
            "pair challenge expired",
        ));
    }
    let _ = Uuid::parse_str(parts[4]).map_err(|_| {
        AppError::unauthorized_code("PAIR_CHALLENGE_INVALID", "invalid pair challenge")
    })?;
    Ok(())
}

fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    const BLOCK_LEN: usize = 64;
    let mut key_block = [0_u8; BLOCK_LEN];
    if key.len() > BLOCK_LEN {
        let mut hasher = Sha256::new();
        hasher.update(key);
        let digest = hasher.finalize();
        key_block[..32].copy_from_slice(&digest);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0x36_u8; BLOCK_LEN];
    let mut opad = [0x5c_u8; BLOCK_LEN];
    for i in 0..BLOCK_LEN {
        ipad[i] ^= key_block[i];
        opad[i] ^= key_block[i];
    }

    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(msg);
    let inner_digest = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_digest);
    outer.finalize().into()
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0_u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

async fn pair(
    State(state): State<AppState>,
    connect: Option<ConnectInfo<std::net::SocketAddr>>,
    Json(req): Json<PairRequestBody>,
) -> Result<Json<PairResponseBody>, AppError> {
    let ip = connect.map(|ConnectInfo(addr)| addr.ip());
    if !state.pair_rate_limiter.try_acquire(ip).await {
        state
            .audit
            .write(
                &state.identity.signing_key,
                None,
                "POST",
                "/pair",
                false,
                "rate limited",
            )
            .await;
        return Err(AppError::too_many_requests_code(
            "PAIR_RATE_LIMITED",
            "too many /pair requests; try again after a short pause",
        ));
    }

    let name = req.device_name.trim();
    if name.is_empty() || name.len() > 128 {
        return Err(AppError::bad_request("device_name must be 1..=128 chars"));
    }
    if req.public_key.len() > 256 {
        return Err(AppError::bad_request("public_key is too large"));
    }

    let (their_fp, their_key) = fingerprint_for_public_key_hex(&req.public_key).map_err(|e| {
        AppError::bad_request_code("PUBLIC_KEY_INVALID", &format!("invalid public key: {e}"))
    })?;

    let expires_at = OffsetDateTime::now_utc() + time::Duration::minutes(10);
    let pair_challenge = state
        .config
        .pair_challenge_secret
        .as_ref()
        .map(|_| new_pair_challenge(&state.identity.fingerprint, &their_fp));
    if state.config.pair_challenge_secret.is_none() {
        let pending_pair = PendingPair {
            name: name.to_string(),
            verifying_key: their_key,
            expires_at,
        };
        state
            .pending_pairs
            .try_insert(their_fp.clone(), pending_pair)
            .map_err(|_| {
                AppError::too_many_requests_code(
                    "PAIR_PENDING_CAPACITY_FULL",
                    "pending pair capacity reached; wait until existing requests expire",
                )
            })?;
    }

    let expires_at_str = expires_at
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_string());

    let our_public_key = hex::encode(state.identity.verifying_key.as_bytes());

    state
        .audit
        .write(
            &state.identity.signing_key,
            Some(&their_fp),
            "POST",
            "/pair",
            true,
            "pair request received",
        )
        .await;

    Ok(Json(PairResponseBody {
        our_device_name: hostname::get()
            .ok()
            .and_then(|s| s.into_string().ok())
            .unwrap_or_else(|| "unknown".to_string()),
        our_public_key,
        our_fingerprint: state.identity.fingerprint.clone(),
        their_fingerprint: their_fp,
        expires_at: expires_at_str,
        pair_challenge,
    }))
}

async fn pair_confirm(
    State(state): State<AppState>,
    connect: Option<ConnectInfo<std::net::SocketAddr>>,
    headers: HeaderMap,
    uri: Uri,
    body: Bytes,
) -> Result<(HeaderMap, Json<serde_json::Value>), AppError> {
    let (fingerprint, device_name, public_key, clock_skew_warning_ms) =
        match state.config.pair_challenge_secret.as_deref() {
            Some(secret) => {
                let req: PairConfirmSecretBody = serde_json::from_slice(&body).map_err(|e| {
                    AppError::bad_request_code("PAIR_CONFIRM_INVALID", &e.to_string())
                })?;

                let name = req.device_name.trim();
                if name.is_empty() || name.len() > 128 {
                    return Err(AppError::bad_request("device_name must be 1..=128 chars"));
                }
                if req.public_key.len() > 256 {
                    return Err(AppError::bad_request("public_key is too large"));
                }
                if req.pair_challenge.len() > 1024 {
                    return Err(AppError::bad_request("pair_challenge is too large"));
                }
                if req.pair_challenge_hmac_b64.len() > 256 {
                    return Err(AppError::bad_request(
                        "pair_challenge_hmac_b64 is too large",
                    ));
                }

                let (their_fp, their_key) = fingerprint_for_public_key_hex(&req.public_key)
                    .map_err(|e| {
                        AppError::bad_request_code(
                            "PUBLIC_KEY_INVALID",
                            &format!("invalid public key: {e}"),
                        )
                    })?;

                let signed = SignedHeaders::parse(&headers)?;
                if signed.fingerprint != their_fp {
                    return Err(AppError::unauthorized_code(
                        "FINGERPRINT_MISMATCH",
                        "fingerprint mismatch for pair confirm",
                    ));
                }

                verify_pair_challenge(&req.pair_challenge, &state.identity.fingerprint, &their_fp)?;

                let hmac_input = format!("{}|{}", req.pair_challenge, their_fp);
                let expected = hmac_sha256(secret.as_bytes(), hmac_input.as_bytes());
                let provided = base64::engine::general_purpose::STANDARD
                    .decode(req.pair_challenge_hmac_b64.as_bytes())
                    .map_err(|_| {
                        AppError::unauthorized_code(
                            "PAIR_CHALLENGE_INVALID",
                            "invalid pair challenge response",
                        )
                    })?;
                if !constant_time_eq(provided.as_slice(), &expected) {
                    return Err(AppError::unauthorized_code(
                        "PAIR_CHALLENGE_INVALID",
                        "pair challenge response invalid",
                    ));
                }

                let content_type = match headers.get(axum::http::header::CONTENT_TYPE) {
                    Some(v) => v.to_str().map_err(|_| {
                        AppError::unauthorized_code(
                            "CONTENT_TYPE_INVALID",
                            "invalid Content-Type header",
                        )
                    })?,
                    None => "",
                };
                let clock_skew_warning_ms = state.verify_signature_message(
                    &signed,
                    &Method::POST,
                    &uri,
                    &body,
                    content_type,
                    &their_key,
                )?;

                if !state
                    .fingerprint_rate_limiter
                    .try_acquire(&signed.fingerprint)
                    .await
                {
                    return Err(AppError::too_many_requests_code(
                        "FINGERPRINT_RATE_LIMITED",
                        "request rate limit exceeded",
                    ));
                }

                state.store_nonce(&signed)?;

                (
                    their_fp,
                    name.to_string(),
                    hex::encode(their_key.as_bytes()),
                    clock_skew_warning_ms,
                )
            }
            None => {
                let (fingerprint, pending, clock_skew_warning_ms) = state
                    .verify_pending_pair(&headers, &Method::POST, &uri, &body)
                    .await?;
                (
                    fingerprint,
                    pending.name,
                    hex::encode(pending.verifying_key.as_bytes()),
                    clock_skew_warning_ms,
                )
            }
        };

    let added_at = OffsetDateTime::now_utc()
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_string());

    let scheme = if state.config.tls_cert.is_some() && state.config.tls_key.is_some() {
        "https"
    } else {
        "http"
    };
    let port = crate::config::parse_bind_address(&state.config.bind)
        .map(|(_, p)| p)
        .unwrap_or(9340);
    let last_seen_url = connect.map(|ConnectInfo(addr)| {
        let host = match addr.ip() {
            std::net::IpAddr::V4(v4) => v4.to_string(),
            std::net::IpAddr::V6(v6) => format!("[{v6}]"),
        };
        format!("{scheme}://{host}:{port}")
    });

    let entry = PeerEntry {
        name: device_name,
        public_key,
        added_at,
        groups: Vec::new(),
        url: None,
        last_seen_url,
    };
    let entry_for_hook = entry.clone();
    state
        .peers
        .upsert_peer(fingerprint.clone(), entry)
        .await
        .map_err(|e| AppError::internal(&e))?;

    state
        .audit
        .write(
            &state.identity.signing_key,
            Some(&fingerprint),
            "POST",
            "/pair/confirm",
            true,
            "paired",
        )
        .await;

    if let Some(webhooks) = state.webhooks.as_ref() {
        webhooks.notify_peer_paired(&fingerprint, &entry_for_hook);
    }

    let mut resp_headers = HeaderMap::new();
    if let Some(ms) = clock_skew_warning_ms
        && let Ok(value) = HeaderValue::from_str(&ms.to_string())
    {
        resp_headers.insert(HEADER_CLOCK_SKEW_WARNING, value);
    }
    Ok((resp_headers, Json(serde_json::json!({ "paired": true }))))
}

#[derive(Debug, Serialize)]
struct DevicesResponse {
    self_fingerprint: String,
    self_public_key: String,
    peers: Vec<PeerInfo>,
}

#[derive(Debug, Serialize)]
struct PeerInfo {
    fingerprint: String,
    name: String,
    public_key: String,
    added_at: String,
}

async fn devices(
    State(state): State<AppState>,
    headers: HeaderMap,
    uri: Uri,
) -> Result<(HeaderMap, Json<DevicesResponse>), AppError> {
    let auth = state
        .verify_signed(&headers, &Method::GET, &uri, &[])
        .await?;

    let peers = state
        .peers
        .list()
        .await
        .into_iter()
        .map(|(fingerprint, entry)| PeerInfo {
            fingerprint,
            name: entry.name,
            public_key: entry.public_key,
            added_at: entry.added_at,
        })
        .collect();

    Ok((
        clock_skew_warning_headers(&auth),
        Json(DevicesResponse {
            self_fingerprint: state.identity.fingerprint.clone(),
            self_public_key: hex::encode(state.identity.verifying_key.as_bytes()),
            peers,
        }),
    ))
}

async fn device_revoke(
    State(state): State<AppState>,
    headers: HeaderMap,
    uri: Uri,
    Path(fingerprint): Path<String>,
) -> Result<(HeaderMap, Json<serde_json::Value>), AppError> {
    let auth = state
        .verify_signed(&headers, &Method::DELETE, &uri, &[])
        .await?;

    if !auth.is_local {
        return Err(AppError::forbidden_code(
            "LOCAL_ONLY",
            "device revocation is local-only",
        ));
    }
    if fingerprint == state.identity.fingerprint {
        return Err(AppError::forbidden_code(
            "REFUSE_SELF_REVOKE",
            "refusing to revoke self fingerprint",
        ));
    }

    let removed = state
        .peers
        .remove_peer(&fingerprint)
        .await
        .map_err(|e| AppError::internal(&e))?;
    if !removed {
        return Err(AppError::not_found_code(
            "DEVICE_NOT_FOUND",
            "unknown fingerprint",
        ));
    }

    state
        .audit
        .write(
            &state.identity.signing_key,
            Some(&auth.fingerprint),
            "DELETE",
            uri.path(),
            true,
            "peer revoked",
        )
        .await;

    if let Some(webhooks) = state.webhooks.as_ref() {
        webhooks.notify_peer_revoked(&fingerprint);
    }

    Ok((
        clock_skew_warning_headers(&auth),
        Json(serde_json::json!({ "revoked": true, "fingerprint": fingerprint })),
    ))
}

#[derive(Debug, Deserialize)]
struct JobPlanQuery {
    dry_run: Option<String>,
}

#[derive(Debug, Deserialize)]
struct KeyRotateRequest {
    new_public_key: String,
}

#[derive(Debug, Serialize)]
struct KeyRotateResponse {
    rotated: bool,
    old_fingerprint: String,
    new_fingerprint: String,
}

async fn key_rotate(
    State(state): State<AppState>,
    connect: Option<ConnectInfo<std::net::SocketAddr>>,
    headers: HeaderMap,
    uri: Uri,
    body: Bytes,
) -> Result<(HeaderMap, Json<KeyRotateResponse>), AppError> {
    let auth = state
        .verify_signed(&headers, &Method::POST, &uri, &body)
        .await?;

    if state.config.key_rotate_requires_local_approval {
        let is_loopback = connect
            .map(|ConnectInfo(addr)| addr.ip().is_loopback())
            .unwrap_or(false);
        if !is_loopback {
            state
                .audit
                .write(
                    &state.identity.signing_key,
                    Some(&auth.fingerprint),
                    "POST",
                    "/key/rotate",
                    false,
                    "key rotation requires local approval",
                )
                .await;
            return Err(AppError::forbidden_code(
                "LOCAL_APPROVAL_REQUIRED",
                "key rotation requires local approval",
            ));
        }
    }

    let req: KeyRotateRequest =
        serde_json::from_slice(&body).map_err(|e| AppError::bad_request(&e.to_string()))?;
    if req.new_public_key.len() > 256 {
        return Err(AppError::bad_request("new_public_key is too large"));
    }

    let (new_fingerprint, verifying_key) = fingerprint_for_public_key_hex(&req.new_public_key)
        .map_err(|e| AppError::bad_request(&format!("invalid new public key: {e}")))?;
    let normalized_public_key = hex::encode(verifying_key.as_bytes());

    if new_fingerprint == auth.fingerprint {
        return Ok((
            clock_skew_warning_headers(&auth),
            Json(KeyRotateResponse {
                rotated: false,
                old_fingerprint: auth.fingerprint,
                new_fingerprint,
            }),
        ));
    }

    state
        .peers
        .rotate_peer_key(
            &auth.fingerprint,
            new_fingerprint.clone(),
            normalized_public_key,
        )
        .await
        .map_err(|e| AppError::bad_request(&e))?;

    state
        .audit
        .write(
            &state.identity.signing_key,
            Some(&auth.fingerprint),
            "POST",
            "/key/rotate",
            true,
            "peer key rotated",
        )
        .await;

    Ok((
        clock_skew_warning_headers(&auth),
        Json(KeyRotateResponse {
            rotated: true,
            old_fingerprint: auth.fingerprint,
            new_fingerprint,
        }),
    ))
}

async fn webhooks_register(
    State(state): State<AppState>,
    headers: HeaderMap,
    uri: Uri,
    body: Bytes,
) -> Result<(HeaderMap, Json<RegisterWebhookResponse>), AppError> {
    let auth = state
        .verify_signed(&headers, &Method::POST, &uri, &body)
        .await?;

    if !state.config.webhooks_enabled {
        return Err(AppError::not_found_code(
            "WEBHOOKS_DISABLED",
            "webhooks are disabled",
        ));
    }
    let Some(webhooks) = state.webhooks.as_ref() else {
        return Err(AppError::internal("webhooks not initialized"));
    };

    let req: RegisterWebhookRequest =
        serde_json::from_slice(&body).map_err(|e| AppError::bad_request(&e.to_string()))?;
    if req.url.len() > 4096 {
        return Err(AppError::bad_request("url is too large"));
    }
    if let Some(types) = req.event_types.as_ref()
        && types.len() > 32
    {
        return Err(AppError::bad_request("event_types is too large"));
    }

    let resp = webhooks
        .register(req)
        .await
        .map_err(|e| AppError::bad_request_code("WEBHOOK_INVALID", &e))?;

    state
        .audit
        .write(
            &state.identity.signing_key,
            Some(&auth.fingerprint),
            "POST",
            "/webhooks",
            true,
            "webhook registered",
        )
        .await;

    Ok((clock_skew_warning_headers(&auth), Json(resp)))
}

async fn webhooks_list(
    State(state): State<AppState>,
    headers: HeaderMap,
    uri: Uri,
) -> Result<(HeaderMap, Json<Vec<WebhookInfo>>), AppError> {
    let auth = state
        .verify_signed(&headers, &Method::GET, &uri, &[])
        .await?;

    if !state.config.webhooks_enabled {
        return Err(AppError::not_found_code(
            "WEBHOOKS_DISABLED",
            "webhooks are disabled",
        ));
    }
    let Some(webhooks) = state.webhooks.as_ref() else {
        return Err(AppError::internal("webhooks not initialized"));
    };

    let info = webhooks.list_masked().await;

    state
        .audit
        .write(
            &state.identity.signing_key,
            Some(&auth.fingerprint),
            "GET",
            "/webhooks",
            true,
            "webhooks listed",
        )
        .await;

    Ok((clock_skew_warning_headers(&auth), Json(info)))
}

#[derive(Debug, Serialize)]
struct WebhookDeleteResponse {
    deleted: bool,
    id: String,
}

async fn webhooks_delete(
    State(state): State<AppState>,
    headers: HeaderMap,
    uri: Uri,
    Path(id): Path<String>,
) -> Result<(HeaderMap, Json<WebhookDeleteResponse>), AppError> {
    let auth = state
        .verify_signed(&headers, &Method::DELETE, &uri, &[])
        .await?;

    if !state.config.webhooks_enabled {
        return Err(AppError::not_found_code(
            "WEBHOOKS_DISABLED",
            "webhooks are disabled",
        ));
    }
    let Some(webhooks) = state.webhooks.as_ref() else {
        return Err(AppError::internal("webhooks not initialized"));
    };

    if id.trim().is_empty() {
        return Err(AppError::bad_request_code(
            "WEBHOOK_ID_INVALID",
            "invalid webhook id",
        ));
    }

    let removed = webhooks.deregister(id.trim()).await;
    if !removed {
        state
            .audit
            .write(
                &state.identity.signing_key,
                Some(&auth.fingerprint),
                "DELETE",
                "/webhooks/:id",
                false,
                "webhook not found",
            )
            .await;
        return Err(AppError::not_found_code(
            "WEBHOOK_NOT_FOUND",
            "webhook not found",
        ));
    }

    state
        .audit
        .write(
            &state.identity.signing_key,
            Some(&auth.fingerprint),
            "DELETE",
            "/webhooks/:id",
            true,
            "webhook deregistered",
        )
        .await;

    Ok((
        clock_skew_warning_headers(&auth),
        Json(WebhookDeleteResponse { deleted: true, id }),
    ))
}

async fn job_plan(
    State(state): State<AppState>,
    headers: HeaderMap,
    uri: Uri,
    Query(q): Query<JobPlanQuery>,
    body: Bytes,
) -> Result<(HeaderMap, Json<PlanResponse>), AppError> {
    let auth = state
        .verify_signed(&headers, &Method::POST, &uri, &body)
        .await?;
    let resp_headers = clock_skew_warning_headers(&auth);

    let req: PlanRequest =
        serde_json::from_slice(&body).map_err(|e| AppError::bad_request(&e.to_string()))?;

    let schema_version = req.schema_version.unwrap_or(1);
    if schema_version != 1 {
        return Err(AppError::bad_request_code(
            "SCHEMA_VERSION_UNSUPPORTED",
            "unsupported schema_version (expected 1)",
        ));
    }

    if req.actions.len() > state.config.max_actions_per_job {
        return Err(AppError::bad_request_code(
            "ACTIONS_TOO_MANY",
            &format!(
                "too many actions in job (got {}, max {})",
                req.actions.len(),
                state.config.max_actions_per_job
            ),
        ));
    }

    let target_domain = extract_domain(&req.target_url)
        .map_err(|e| AppError::bad_request(&format!("invalid target_url: {e}")))?;

    let mut domains_to_check = std::collections::BTreeSet::new();
    domains_to_check.insert(target_domain.clone());
    for step in &req.actions {
        if let Action::Open { url, .. } = step.action() {
            let d = extract_domain(url)
                .map_err(|e| AppError::bad_request(&format!("invalid url: {e}")))?;
            domains_to_check.insert(d);
        }
    }
    let domains_to_check: Vec<String> = domains_to_check.into_iter().collect();

    let hot = state.hot_config.load();
    let layers = gatekeeper::layers_required_steps(&req.actions);
    if let Err(e) = gatekeeper::validate_layer_c(hot.layer_c_enabled, auth.is_local, &layers) {
        let code = if !hot.layer_c_enabled {
            "LAYER_C_DISABLED"
        } else if !auth.is_local {
            "LAYER_C_LOCAL_ONLY"
        } else {
            "LAYER_C_FORBIDDEN"
        };
        return Err(AppError::forbidden_code(code, &e));
    }
    if let Err(e) =
        gatekeeper::validate_domain_whitelist(&domains_to_check, &req.whitelist, &layers)
    {
        let code = if req.whitelist.is_none() {
            "WHITELIST_REQUIRED"
        } else {
            "DOMAIN_NOT_WHITELISTED"
        };
        return Err(AppError::forbidden_code(code, &e));
    }

    let side_effects = gatekeeper::side_effects_steps(&req.actions);
    let commit_required = gatekeeper::commit_required(&layers);
    let dry_run = match q.dry_run.as_deref() {
        None => false,
        Some(raw) => parse_boolish(raw).ok_or_else(|| {
            AppError::bad_request_code(
                "INVALID_QUERY",
                "invalid dry_run (expected true/false or 1/0)",
            )
        })?,
    };

    let fp = auth.fingerprint.clone();
    let span = tracing::info_span!(
        "clawmesh.job.plan",
        fingerprint = %fp,
        is_local = auth.is_local,
        target_domain = %target_domain,
        actions = req.actions.len(),
        commit_required,
        dry_run,
        job_id = tracing::field::Empty,
        job_status = tracing::field::Empty,
        evidence_head_hash_prefix = tracing::field::Empty,
        steps_ok = tracing::field::Empty,
        steps_failed = tracing::field::Empty,
        duration_ms = tracing::field::Empty,
    );

    let response = async move {
        if commit_required || dry_run {
            let record = state.plans.create(crate::plan::PlanCreate {
                requester_fingerprint: fp.clone(),
                target_url: req.target_url.clone(),
                target_domain: target_domain.clone(),
                actions: req.actions.clone(),
                whitelist: req.whitelist.clone(),
                continue_on_error: req.continue_on_error,
                layers_required: layers.clone(),
                side_effects: side_effects.clone(),
            });
            // Reserve a job_id so clients can subscribe to /job/:id/stream before committing.
            state.job_streams.ensure(&record.job_id);

            let expires_at = record
                .expires_at
                .format(&time::format_description::well_known::Rfc3339)
                .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_string());

            state
                .audit
                .write(
                    &state.identity.signing_key,
                    Some(&fp),
                    "POST",
                    "/job/plan",
                    true,
                    "plan created",
                )
                .await;

            Ok(PlanResponse {
                plan_id: record.plan_id,
                plan_hash: record.plan_hash,
                expires_at,
                target_domain,
                layers_required: layers,
                side_effects,
                commit_required: true,
                job_id: Some(record.job_id),
                immediate: None,
            })
        } else {
            let timeout = state.config.job_timeout;
            let job_id = format!("job_{}", Uuid::new_v4());
            let started = std::time::Instant::now();

            let result = tokio::time::timeout(timeout, async {
                let executed = execute_actions(
                    &state.config,
                    state.browser_pool.as_deref(),
                    &req.actions,
                    None,
                    req.continue_on_error,
                    None,
                )
                .await?;
                let outcomes = materialize_outcomes(&state.evidence, &job_id, executed).await?;
                let evidence_head_hash = state
                    .evidence
                    .write_job_evidence(&job_id, &outcomes, &state.identity.signing_key)
                    .await?;

                let status = if outcomes.iter().all(|o| o.ok) {
                    JobStatus::Completed
                } else {
                    JobStatus::Failed
                };

                Ok::<JobResult, String>(JobResult {
                    job_id,
                    status,
                    evidence_head_hash,
                    outcomes,
                })
            })
            .await
            .map_err(|_| {
                metrics::histogram!(
                    "clawmesh_job_duration_seconds",
                    "status" => "timeout",
                )
                .record(started.elapsed().as_secs_f64());
                AppError::gateway_timeout_code("JOB_TIMEOUT", "job execution timed out")
            })?
            .map_err(|e| {
                metrics::histogram!(
                    "clawmesh_job_duration_seconds",
                    "status" => "error",
                )
                .record(started.elapsed().as_secs_f64());
                AppError::internal(&e)
            })?;

            metrics::histogram!(
                "clawmesh_job_duration_seconds",
                "status" => match result.status {
                    JobStatus::Completed => "completed",
                    JobStatus::Failed => "failed",
                },
            )
            .record(started.elapsed().as_secs_f64());

            state
                .audit
                .write(
                    &state.identity.signing_key,
                    Some(&fp),
                    "POST",
                    "/job/plan",
                    true,
                    "immediate execution completed",
                )
                .await;

            let steps_ok = result.outcomes.iter().filter(|o| o.ok).count();
            let steps_failed = result.outcomes.len().saturating_sub(steps_ok);
            let evidence_prefix = result
                .evidence_head_hash
                .get(..16)
                .unwrap_or(&result.evidence_head_hash);
            tracing::Span::current().record("job_id", result.job_id.as_str());
            tracing::Span::current().record(
                "job_status",
                match result.status {
                    JobStatus::Completed => "completed",
                    JobStatus::Failed => "failed",
                },
            );
            tracing::Span::current().record("evidence_head_hash_prefix", evidence_prefix);
            tracing::Span::current().record("steps_ok", steps_ok as i64);
            tracing::Span::current().record("steps_failed", steps_failed as i64);
            tracing::Span::current().record("duration_ms", started.elapsed().as_millis() as i64);

            tracing::info!(
                job_id = %result.job_id,
                status = ?result.status,
                steps_total = result.outcomes.len(),
                steps_ok,
                steps_failed,
                duration_ms = started.elapsed().as_millis() as u64,
                evidence_head_hash = %result.evidence_head_hash,
                "job execution completed"
            );

            if let Some(webhooks) = state.webhooks.as_ref() {
                webhooks.notify_job(&result);
            }

            Ok(PlanResponse {
                plan_id: format!("plan_immediate_{}", Uuid::new_v4()),
                plan_hash: "sha256:immediate".to_string(),
                expires_at: OffsetDateTime::now_utc()
                    .format(&time::format_description::well_known::Rfc3339)
                    .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_string()),
                target_domain,
                layers_required: layers,
                side_effects,
                commit_required: false,
                job_id: Some(result.job_id.clone()),
                immediate: Some(result),
            })
        }
    }
    .instrument(span)
    .await?;

    Ok((resp_headers, Json(response)))
}

fn parse_boolish(raw: &str) -> Option<bool> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "y" | "on" => Some(true),
        "0" | "false" | "no" | "n" | "off" => Some(false),
        _ => None,
    }
}

async fn job_commit(
    State(state): State<AppState>,
    headers: HeaderMap,
    uri: Uri,
    body: Bytes,
) -> Result<(HeaderMap, Json<JobResult>), AppError> {
    let auth = state
        .verify_signed(&headers, &Method::POST, &uri, &body)
        .await?;
    let resp_headers = clock_skew_warning_headers(&auth);

    let req: CommitRequest =
        serde_json::from_slice(&body).map_err(|e| AppError::bad_request(&e.to_string()))?;

    let fp = auth.fingerprint.clone();
    let plan_id = req.plan_id.clone();
    let span = tracing::info_span!(
        "clawmesh.job.commit",
        fingerprint = %fp,
        plan_id = %plan_id,
        job_id = tracing::field::Empty,
        job_status = tracing::field::Empty,
        evidence_head_hash_prefix = tracing::field::Empty,
        steps_ok = tracing::field::Empty,
        steps_failed = tracing::field::Empty,
        duration_ms = tracing::field::Empty,
    );

    let response = async move {
        let record = state
            .plans
            .take_for_commit(&req.plan_id, &req.plan_hash, &fp)
            .map_err(|e| match e {
                crate::plan::TakeForCommitError::UnknownOrExpired => AppError::bad_request_code(
                    "PLAN_UNKNOWN_OR_EXPIRED",
                    "unknown or expired plan_id",
                ),
                crate::plan::TakeForCommitError::PlanHashMismatch => {
                    AppError::forbidden_code("PLAN_HASH_MISMATCH", "plan_hash mismatch")
                }
                crate::plan::TakeForCommitError::RequesterMismatch => AppError::forbidden_code(
                    "PLAN_REQUESTER_MISMATCH",
                    "commit must be performed by the same device that created the plan",
                ),
            })?;

        let timeout = state.config.job_timeout;
        let job_id = record.job_id.clone();
        let started = std::time::Instant::now();
        let progress = state.job_streams.ensure(&job_id);

        let allowed = record.whitelist.as_ref().map(|w| w.domains.as_slice());
        let (status, evidence_head_hash, outcomes) = match tokio::time::timeout(timeout, async {
            let executed = execute_actions(
                &state.config,
                state.browser_pool.as_deref(),
                &record.actions,
                allowed,
                record.continue_on_error,
                Some(&progress),
            )
            .await?;
            let outcomes = materialize_outcomes(&state.evidence, &job_id, executed).await?;
            let evidence_head_hash = state
                .evidence
                .write_job_evidence(&job_id, &outcomes, &state.identity.signing_key)
                .await?;

            let status = if outcomes.iter().all(|o| o.ok) {
                JobStatus::Completed
            } else {
                JobStatus::Failed
            };

            Ok::<(JobStatus, String, Vec<clawmesh_types::ActionOutcome>), String>((
                status,
                evidence_head_hash,
                outcomes,
            ))
        })
        .await
        {
            Ok(inner) => match inner {
                Ok(v) => v,
                Err(e) => {
                    metrics::histogram!(
                        "clawmesh_job_duration_seconds",
                        "status" => "error",
                    )
                    .record(started.elapsed().as_secs_f64());
                    state.job_streams.fail(&job_id, "INTERNAL", &e).await;
                    return Err(AppError::internal(&e));
                }
            },
            Err(_) => {
                metrics::histogram!(
                    "clawmesh_job_duration_seconds",
                    "status" => "timeout",
                )
                .record(started.elapsed().as_secs_f64());
                state
                    .job_streams
                    .fail(&job_id, "JOB_TIMEOUT", "job execution timed out")
                    .await;
                return Err(AppError::gateway_timeout_code(
                    "JOB_TIMEOUT",
                    "job execution timed out",
                ));
            }
        };

        metrics::histogram!(
            "clawmesh_job_duration_seconds",
            "status" => match status {
                JobStatus::Completed => "completed",
                JobStatus::Failed => "failed",
            },
        )
        .record(started.elapsed().as_secs_f64());

        state
            .audit
            .write(
                &state.identity.signing_key,
                Some(&fp),
                "POST",
                "/job/commit",
                true,
                "job committed",
            )
            .await;

        let job = JobResult {
            job_id,
            status,
            evidence_head_hash,
            outcomes,
        };

        let steps_ok = job.outcomes.iter().filter(|o| o.ok).count();
        let steps_failed = job.outcomes.len().saturating_sub(steps_ok);
        let evidence_prefix = job
            .evidence_head_hash
            .get(..16)
            .unwrap_or(&job.evidence_head_hash);
        tracing::Span::current().record("job_id", job.job_id.as_str());
        tracing::Span::current().record(
            "job_status",
            match job.status {
                JobStatus::Completed => "completed",
                JobStatus::Failed => "failed",
            },
        );
        tracing::Span::current().record("evidence_head_hash_prefix", evidence_prefix);
        tracing::Span::current().record("steps_ok", steps_ok as i64);
        tracing::Span::current().record("steps_failed", steps_failed as i64);
        tracing::Span::current().record("duration_ms", started.elapsed().as_millis() as i64);

        tracing::info!(
            job_id = %job.job_id,
            status = ?job.status,
            steps_total = job.outcomes.len(),
            steps_ok,
            steps_failed,
            duration_ms = started.elapsed().as_millis() as u64,
            evidence_head_hash = %job.evidence_head_hash,
            "job execution completed"
        );

        if let Some(webhooks) = state.webhooks.as_ref() {
            webhooks.notify_job(&job);
        }

        state.job_streams.finish(&job.job_id, job.clone()).await;

        Ok(job)
    }
    .instrument(span)
    .await?;

    Ok((resp_headers, Json(response)))
}

fn sse_event_for_job_stream(ev: &crate::job_stream::StoredEvent) -> Event {
    let name = match ev.event {
        crate::job_stream::JobStreamEvent::Step { .. } => "step",
        crate::job_stream::JobStreamEvent::Done { .. } => "done",
        crate::job_stream::JobStreamEvent::Error { .. } => "error",
    };
    let data = serde_json::to_string(&ev.event).unwrap_or_else(|_| {
        r#"{"type":"error","error_code":"INTERNAL","message":"failed to serialize stream event"}"#
            .to_string()
    });
    Event::default()
        .id(ev.id.to_string())
        .event(name)
        .data(data)
}

async fn job_stream(
    State(state): State<AppState>,
    headers: HeaderMap,
    uri: Uri,
    Path(job_id): Path<String>,
) -> Result<Response, AppError> {
    let auth = state
        .verify_signed(&headers, &Method::GET, &uri, &[])
        .await?;
    let clock_skew_header = auth
        .clock_skew_warning_ms
        .and_then(|ms| HeaderValue::from_str(&ms.to_string()).ok());

    let last_event_id = match headers.get("Last-Event-ID") {
        None => None,
        Some(v) => {
            let raw = v.to_str().map_err(|_| {
                AppError::bad_request_code("LAST_EVENT_ID_INVALID", "invalid Last-Event-ID")
            })?;
            let id = raw.trim().parse::<u64>().map_err(|_| {
                AppError::bad_request_code("LAST_EVENT_ID_INVALID", "invalid Last-Event-ID")
            })?;
            Some(id)
        }
    };

    let Some(subscription) = state.job_streams.subscribe(&job_id, last_event_id).await else {
        return Err(AppError::not_found_code(
            "JOB_STREAM_NOT_FOUND",
            "unknown job_id",
        ));
    };

    let keep_alive = KeepAlive::new()
        .interval(StdDuration::from_secs(15))
        .text("keep-alive");

    type BoxSseStream =
        Pin<Box<dyn tokio_stream::Stream<Item = Result<Event, std::convert::Infallible>> + Send>>;

    match subscription {
        crate::job_stream::Subscription::Gap {
            earliest_id,
            message,
        } => {
            let ev = crate::job_stream::StoredEvent {
                id: earliest_id,
                event: crate::job_stream::JobStreamEvent::Error {
                    error_code: "STREAM_GAP".to_string(),
                    message,
                },
            };
            let stream: BoxSseStream =
                Box::pin(tokio_stream::iter([Ok(sse_event_for_job_stream(&ev))]));
            let mut resp = Sse::new(stream).keep_alive(keep_alive).into_response();
            if let Some(value) = clock_skew_header.clone() {
                resp.headers_mut().insert(HEADER_CLOCK_SKEW_WARNING, value);
            }
            Ok(resp)
        }
        crate::job_stream::Subscription::ReplayOnly(replay) => {
            let stream: BoxSseStream = Box::pin(tokio_stream::iter(
                replay
                    .into_iter()
                    .map(|ev| Ok(sse_event_for_job_stream(&ev))),
            ));
            let mut resp = Sse::new(stream).keep_alive(keep_alive).into_response();
            if let Some(value) = clock_skew_header.clone() {
                resp.headers_mut().insert(HEADER_CLOCK_SKEW_WARNING, value);
            }
            Ok(resp)
        }
        crate::job_stream::Subscription::Live { replay, rx } => {
            use std::sync::atomic::{AtomicU64, Ordering};
            use tokio_stream::wrappers::errors::BroadcastStreamRecvError;

            struct UntilTerminal<S> {
                inner: Pin<Box<S>>,
                finished: bool,
            }

            impl<S> UntilTerminal<S> {
                fn new(inner: S) -> Self {
                    Self {
                        inner: Box::pin(inner),
                        finished: false,
                    }
                }
            }

            impl<S> tokio_stream::Stream for UntilTerminal<S>
            where
                S: tokio_stream::Stream<Item = crate::job_stream::StoredEvent>,
            {
                type Item = crate::job_stream::StoredEvent;

                fn poll_next(
                    mut self: Pin<&mut Self>,
                    cx: &mut Context<'_>,
                ) -> Poll<Option<Self::Item>> {
                    if self.finished {
                        return Poll::Ready(None);
                    }
                    match self.inner.as_mut().poll_next(cx) {
                        Poll::Ready(Some(ev)) => {
                            if matches!(
                                ev.event,
                                crate::job_stream::JobStreamEvent::Done { .. }
                                    | crate::job_stream::JobStreamEvent::Error { .. }
                            ) {
                                self.finished = true;
                            }
                            Poll::Ready(Some(ev))
                        }
                        other => other,
                    }
                }
            }

            let initial_last_id = replay
                .last()
                .map(|e| e.id)
                .or(last_event_id)
                .unwrap_or(u64::MAX);
            let last_id = Arc::new(AtomicU64::new(initial_last_id));

            let replay_stream = tokio_stream::iter(replay.into_iter());
            let last_id_for_live = Arc::clone(&last_id);
            let base = BroadcastStream::new(rx).filter_map(move |msg| match msg {
                Ok(ev) => {
                    last_id_for_live.store(ev.id, Ordering::SeqCst);
                    Some(ev)
                }
                Err(BroadcastStreamRecvError::Lagged(n)) => {
                    let id = last_id_for_live.load(Ordering::SeqCst);
                    Some(crate::job_stream::StoredEvent {
                        id: if id == u64::MAX { 0 } else { id },
                        event: crate::job_stream::JobStreamEvent::Error {
                            error_code: "STREAM_LAGGED".to_string(),
                            message: format!(
                                "client lagged behind and missed {n} events; reconnect to resume with Last-Event-ID"
                            ),
                        },
                    })
                }
            });

            let combined = replay_stream.chain(UntilTerminal::new(base));
            let stream: BoxSseStream =
                Box::pin(combined.map(|ev| Ok(sse_event_for_job_stream(&ev))));
            let mut resp = Sse::new(stream).keep_alive(keep_alive).into_response();
            if let Some(value) = clock_skew_header.clone() {
                resp.headers_mut().insert(HEADER_CLOCK_SKEW_WARNING, value);
            }
            Ok(resp)
        }
    }
}

async fn job_evidence(
    State(state): State<AppState>,
    headers: HeaderMap,
    uri: Uri,
    Path(job_id): Path<String>,
) -> Result<(HeaderMap, Json<Vec<EvidenceRecord>>), AppError> {
    let auth = state
        .verify_signed(&headers, &Method::GET, &uri, &[])
        .await?;

    let records = state
        .evidence
        .read_job_evidence(&job_id)
        .await
        .map_err(|e| AppError::not_found(&e))?;
    Ok((clock_skew_warning_headers(&auth), Json(records)))
}

#[derive(Deserialize)]
struct ScreenshotQuery {
    seq: Option<u32>,
}

async fn job_screenshot(
    State(state): State<AppState>,
    headers: HeaderMap,
    uri: Uri,
    Path(job_id): Path<String>,
    Query(q): Query<ScreenshotQuery>,
) -> Result<impl IntoResponse, AppError> {
    let auth = state
        .verify_signed(&headers, &Method::GET, &uri, &[])
        .await?;

    let seq = match q.seq {
        Some(seq) => seq,
        None => {
            let records = state
                .evidence
                .read_job_evidence(&job_id)
                .await
                .map_err(|e| AppError::not_found(&e))?;

            let screenshot_seqs: Vec<u32> = records
                .iter()
                .filter(|r| matches!(r.action, Action::Screenshot { .. }))
                .map(|r| r.seq)
                .collect();

            match screenshot_seqs.as_slice() {
                [] => return Err(AppError::not_found("no screenshot found for job_id")),
                [only] => *only,
                many => {
                    return Err(AppError::bad_request(&format!(
                        "multiple screenshots exist for this job; specify ?seq=<n>. available seq={many:?}"
                    )));
                }
            }
        }
    };
    let bytes = state
        .evidence
        .read_screenshot(&job_id, seq)
        .await
        .map_err(|e| AppError::not_found(&e))?;

    let mut headers = HeaderMap::new();
    headers.insert(
        axum::http::header::CONTENT_TYPE,
        "image/png".parse().unwrap(),
    );
    if let Some(ms) = auth.clock_skew_warning_ms
        && let Ok(value) = HeaderValue::from_str(&ms.to_string())
    {
        headers.insert(HEADER_CLOCK_SKEW_WARNING, value);
    }
    Ok((StatusCode::OK, headers, Bytes::from(bytes)))
}

#[derive(Deserialize)]
struct AuditQuery {
    limit: Option<usize>,
}

async fn audit_tail(
    State(state): State<AppState>,
    headers: HeaderMap,
    uri: Uri,
    Query(q): Query<AuditQuery>,
) -> Result<(HeaderMap, Json<Vec<crate::audit::AuditEntry>>), AppError> {
    let auth = state
        .verify_signed(&headers, &Method::GET, &uri, &[])
        .await?;
    let limit = q.limit.unwrap_or(50).min(1000);
    Ok((
        clock_skew_warning_headers(&auth),
        Json(state.audit.tail(limit).await),
    ))
}

#[derive(Debug, Clone)]
struct AppError {
    status: StatusCode,
    code: &'static str,
    message: String,
}

impl AppError {
    fn new(status: StatusCode, code: &'static str, msg: &str) -> Self {
        Self {
            status,
            code,
            message: msg.to_string(),
        }
    }

    fn bad_request(msg: &str) -> Self {
        Self::bad_request_code("BAD_REQUEST", msg)
    }
    fn bad_request_code(code: &'static str, msg: &str) -> Self {
        Self::new(StatusCode::BAD_REQUEST, code, msg)
    }

    fn unauthorized_code(code: &'static str, msg: &str) -> Self {
        Self::new(StatusCode::UNAUTHORIZED, code, msg)
    }

    fn forbidden_code(code: &'static str, msg: &str) -> Self {
        Self::new(StatusCode::FORBIDDEN, code, msg)
    }

    fn too_many_requests_code(code: &'static str, msg: &str) -> Self {
        Self::new(StatusCode::TOO_MANY_REQUESTS, code, msg)
    }

    fn not_found(msg: &str) -> Self {
        Self::not_found_code("NOT_FOUND", msg)
    }
    fn not_found_code(code: &'static str, msg: &str) -> Self {
        Self::new(StatusCode::NOT_FOUND, code, msg)
    }

    fn internal(msg: &str) -> Self {
        Self::internal_code("INTERNAL", msg)
    }
    fn internal_code(code: &'static str, msg: &str) -> Self {
        Self::new(StatusCode::INTERNAL_SERVER_ERROR, code, msg)
    }

    fn gateway_timeout_code(code: &'static str, msg: &str) -> Self {
        Self::new(StatusCode::GATEWAY_TIMEOUT, code, msg)
    }
}

impl IntoResponse for AppError {
    fn into_response(self) -> axum::response::Response {
        (
            self.status,
            Json(serde_json::json!({ "error": self.message, "error_code": self.code })),
        )
            .into_response()
    }
}

fn header_str(headers: &HeaderMap, name: &str) -> Result<String, AppError> {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string())
        .ok_or_else(|| {
            AppError::unauthorized_code("MISSING_HEADER", &format!("missing header: {name}"))
        })
}

fn decode_signature(b64: &str) -> Result<Signature, AppError> {
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(b64.as_bytes())
        .map_err(|_| {
            AppError::unauthorized_code("SIGNATURE_INVALID", "invalid base64 signature")
        })?;
    let arr: [u8; 64] = bytes.as_slice().try_into().map_err(|_| {
        AppError::unauthorized_code("SIGNATURE_INVALID", "invalid signature length")
    })?;
    Ok(Signature::from_bytes(&arr))
}

fn extract_domain(target_url: &str) -> Result<String, String> {
    let uri: Uri = target_url.parse().map_err(|_| "parse error")?;
    let authority = uri.authority().ok_or("missing host")?;
    Ok(authority.host().to_string())
}

fn resolve_bind_address(bind: &str) -> Result<std::net::SocketAddr, String> {
    let (host_raw, port) = crate::config::parse_bind_address(bind)?;
    let host = if host_raw == "localhost" {
        "127.0.0.1".to_string()
    } else {
        host_raw
    };

    if host == "tailscale0" || host.starts_with("utun") {
        let ifaces = get_if_addrs::get_if_addrs().map_err(|e| e.to_string())?;
        for iface in ifaces {
            if iface.name != host {
                continue;
            }
            if let std::net::IpAddr::V4(ip) = iface.ip() {
                return Ok(std::net::SocketAddr::new(std::net::IpAddr::V4(ip), port));
            }
        }
        return Err(format!(
            "bind interface '{host}' has no IPv4 address; use an explicit 100.64.0.0/10 address instead"
        ));
    }

    let ip: std::net::IpAddr = host.parse().map_err(|_| {
        format!("bind host must be an IP address or supported interface name: {host}")
    })?;
    Ok(std::net::SocketAddr::new(ip, port))
}

async fn materialize_outcomes(
    evidence: &EvidenceStore,
    job_id: &str,
    executed: Vec<crate::executor::ExecutedStep>,
) -> Result<Vec<clawmesh_types::ActionOutcome>, String> {
    let mut out = Vec::with_capacity(executed.len());
    for (idx, step) in executed.into_iter().enumerate() {
        let seq = idx as u32;
        let mut ok = step.ok;
        let mut summary = step.summary;
        if let Some(png) = step.screenshot_png {
            match evidence.write_screenshot_png(job_id, seq, &png).await {
                Ok(hash) => summary = format!("{summary} {hash}"),
                Err(e) => {
                    ok = false;
                    summary = format!("{summary} screenshot_storage_failed: {e}");
                }
            }
        }
        out.push(clawmesh_types::ActionOutcome {
            action: step.action,
            ok,
            summary,
        });
    }
    Ok(out)
}
