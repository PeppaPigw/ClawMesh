// SPDX-License-Identifier: MIT

use std::collections::BTreeSet;
use std::future::Future;
use std::net::IpAddr;
use std::net::Ipv4Addr;
use std::net::Ipv6Addr;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;
use std::time::Instant;

use base64::Engine as _;
use ed25519_dalek::Signer as _;
use reqwest::{Client, Url};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use tokio::sync::{RwLock, Semaphore};
use uuid::Uuid;

use crate::crypto::DeviceIdentity;

pub const EVENT_JOB_COMPLETED: &str = "job.completed";
pub const EVENT_JOB_FAILED: &str = "job.failed";
pub const EVENT_PEER_PAIRED: &str = "peer.paired";
pub const EVENT_PEER_REVOKED: &str = "peer.revoked";

pub const KNOWN_EVENT_TYPES: [&str; 4] = [
    EVENT_JOB_COMPLETED,
    EVENT_JOB_FAILED,
    EVENT_PEER_PAIRED,
    EVENT_PEER_REVOKED,
];

const HEADER_FP: &str = "X-ClawMesh-Fingerprint";
const HEADER_TS: &str = "X-ClawMesh-Timestamp";
const HEADER_NONCE: &str = "X-ClawMesh-Nonce";
const HEADER_SIG: &str = "X-ClawMesh-Signature";

const MAX_RETRIES: u32 = 3;

#[derive(Debug, Clone)]
pub struct WebhookPolicy {
    pub allowed_url_prefixes: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct RegisterWebhookRequest {
    pub url: String,
    #[serde(default)]
    pub event_types: Option<Vec<String>>,
}

#[derive(Debug, Clone, Serialize)]
pub struct RegisterWebhookResponse {
    pub registered: bool,
    pub id: String,
    pub url: String,
    pub event_types: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct WebhookInfo {
    pub id: String,
    pub url_prefix: String,
    pub event_types: Vec<String>,
}

#[derive(Debug, Clone)]
struct WebhookRegistration {
    id: String,
    url: String,
    /// `None` means "all events".
    event_types: Option<BTreeSet<String>>,
}

impl WebhookRegistration {
    fn wants(&self, event_type: &str) -> bool {
        match &self.event_types {
            None => true,
            Some(set) => set.contains(event_type),
        }
    }
}

struct WebhookManagerInner {
    identity: Arc<DeviceIdentity>,
    client: Client,
    registrations: RwLock<Vec<WebhookRegistration>>,
    semaphore: Arc<Semaphore>,
    policy: WebhookPolicy,
    file: PathBuf,
}

#[derive(Clone)]
pub struct WebhookManager {
    inner: Arc<WebhookManagerInner>,
}

impl WebhookManager {
    pub async fn new(
        identity: Arc<DeviceIdentity>,
        policy: WebhookPolicy,
        file: PathBuf,
    ) -> Result<Self, String> {
        let client = Client::builder()
            .user_agent(format!("clawmesh-worker/{}", env!("CARGO_PKG_VERSION")))
            .timeout(Duration::from_secs(10))
            .build()
            .map_err(|e| format!("init webhook client: {e}"))?;

        let policy = WebhookPolicy {
            allowed_url_prefixes: normalize_allowed_prefixes(&policy.allowed_url_prefixes)?,
        };

        let manager = Self {
            inner: Arc::new(WebhookManagerInner {
                identity,
                client,
                registrations: RwLock::new(Vec::new()),
                semaphore: Arc::new(Semaphore::new(32)),
                policy,
                file,
            }),
        };

        manager.load_from_disk().await?;
        Ok(manager)
    }

    pub async fn register(
        &self,
        req: RegisterWebhookRequest,
    ) -> Result<RegisterWebhookResponse, String> {
        let url = validate_webhook_url(&req.url, &self.inner.policy).await?;
        let event_types = normalize_event_types(req.event_types.as_deref())?;
        let id = {
            let mut guard = self.inner.registrations.write().await;
            if let Some(existing) = guard.iter_mut().find(|r| r.url == url) {
                existing.event_types = event_types.clone();
                let id = existing.id.clone();
                self.persist_locked(&guard).await?;
                id
            } else {
                let new_id = Uuid::new_v4().to_string();
                guard.push(WebhookRegistration {
                    id: new_id.clone(),
                    url: url.clone(),
                    event_types: event_types.clone(),
                });
                self.persist_locked(&guard).await?;
                new_id
            }
        };

        Ok(RegisterWebhookResponse {
            registered: true,
            id,
            url: url.clone(),
            event_types: event_types_to_vec(event_types),
        })
    }

    pub async fn list_masked(&self) -> Vec<WebhookInfo> {
        let registrations = { self.inner.registrations.read().await.clone() };
        registrations
            .into_iter()
            .map(|r| WebhookInfo {
                id: r.id,
                url_prefix: mask_url_prefix(&r.url),
                event_types: event_types_to_vec(r.event_types),
            })
            .collect()
    }

    pub async fn deregister(&self, id: &str) -> bool {
        let mut guard = self.inner.registrations.write().await;
        let before = guard.len();
        guard.retain(|r| r.id != id);
        let removed = guard.len() != before;
        if removed {
            let _ = self.persist_locked(&guard).await;
        }
        removed
    }

    pub fn notify_job(&self, job: &clawmesh_types::JobResult) {
        let event_type = match job.status {
            clawmesh_types::JobStatus::Completed => EVENT_JOB_COMPLETED,
            clawmesh_types::JobStatus::Failed => EVENT_JOB_FAILED,
        };
        let data = serde_json::to_value(job).unwrap_or_else(|_| {
            serde_json::json!({
                "job_id": job.job_id,
                "status": format!("{:?}", job.status),
                "evidence_head_hash": job.evidence_head_hash,
            })
        });
        self.spawn_notify(event_type, data);
    }

    pub fn notify_peer_paired(&self, fingerprint: &str, peer: &crate::pairing::PeerEntry) {
        self.spawn_notify(
            EVENT_PEER_PAIRED,
            serde_json::json!({
                "fingerprint": fingerprint,
                "name": peer.name,
                "public_key": peer.public_key,
                "added_at": peer.added_at,
                "url": peer.url,
                "last_seen_url": peer.last_seen_url,
            }),
        );
    }

    pub fn notify_peer_revoked(&self, fingerprint: &str) {
        self.spawn_notify(
            EVENT_PEER_REVOKED,
            serde_json::json!({ "fingerprint": fingerprint }),
        );
    }

    fn spawn_notify(&self, event_type: &'static str, data: serde_json::Value) {
        let this = self.clone();
        tokio::spawn(async move {
            this.notify_event(event_type, data).await;
        });
    }

    async fn notify_event(&self, event_type: &'static str, data: serde_json::Value) {
        let registrations = { self.inner.registrations.read().await.clone() };
        if registrations.is_empty() {
            return;
        }

        for reg in registrations {
            if !reg.wants(event_type) {
                continue;
            }
            let Ok(permit) = Arc::clone(&self.inner.semaphore).acquire_owned().await else {
                tracing::warn!("webhook notify dropped (semaphore closed)");
                return;
            };
            let client = self.inner.client.clone();
            let identity = Arc::clone(&self.inner.identity);
            let url = reg.url.clone();
            let url_prefix = mask_url_prefix(&url);
            let payload = WebhookPayload {
                event_type: event_type.to_string(),
                worker_fingerprint: identity.fingerprint.clone(),
                timestamp: now_rfc3339(),
                data: data.clone(),
            };
            tokio::spawn(async move {
                let _permit = permit;
                let started = Instant::now();
                match post_signed_webhook_with_retry(&client, &identity, &url, &payload).await {
                    Ok(()) => {
                        metrics::counter!(
                            "clawmesh_webhook_deliveries_total",
                            "event_type" => event_type,
                            "success" => "true",
                        )
                        .increment(1);
                        metrics::histogram!(
                            "clawmesh_webhook_delivery_duration_seconds",
                            "event_type" => event_type,
                            "success" => "true",
                        )
                        .record(started.elapsed().as_secs_f64());
                    }
                    Err(e) => {
                        metrics::counter!(
                            "clawmesh_webhook_deliveries_total",
                            "event_type" => event_type,
                            "success" => "false",
                        )
                        .increment(1);
                        metrics::histogram!(
                            "clawmesh_webhook_delivery_duration_seconds",
                            "event_type" => event_type,
                            "success" => "false",
                        )
                        .record(started.elapsed().as_secs_f64());
                        tracing::warn!(
                            event_type = %event_type,
                            url_prefix = %url_prefix,
                            error = %e,
                            "webhook delivery failed after retries"
                        );
                    }
                }
            });
        }
    }

    async fn load_from_disk(&self) -> Result<(), String> {
        let path = self.inner.file.clone();
        let exists = tokio::fs::try_exists(&path)
            .await
            .map_err(|e| format!("check webhooks file: {e}"))?;
        if !exists {
            return Ok(());
        }
        let raw = tokio::fs::read_to_string(&path)
            .await
            .map_err(|e| format!("read webhooks file: {e}"))?;
        let parsed: WebhooksFile =
            serde_json::from_str(&raw).map_err(|e| format!("parse webhooks file: {e}"))?;
        if parsed.version != 1 {
            return Err(format!(
                "unsupported webhooks file version (expected 1): {}",
                parsed.version
            ));
        }

        let mut regs = Vec::new();
        for entry in parsed.registrations {
            let url = match validate_webhook_url(&entry.url, &self.inner.policy).await {
                Ok(u) => u,
                Err(e) => {
                    tracing::warn!(error = %e, url_prefix = %mask_url_prefix(&entry.url), "dropping invalid persisted webhook");
                    continue;
                }
            };
            let ev = match normalize_event_types(entry.event_types.as_deref()) {
                Ok(v) => v,
                Err(e) => {
                    tracing::warn!(error = %e, url_prefix = %mask_url_prefix(&entry.url), "dropping persisted webhook with invalid event types");
                    continue;
                }
            };
            regs.push(WebhookRegistration {
                id: entry.id,
                url,
                event_types: ev,
            });
        }

        *self.inner.registrations.write().await = regs;
        Ok(())
    }

    async fn persist_locked(&self, regs: &[WebhookRegistration]) -> Result<(), String> {
        let path = self.inner.file.clone();
        let parent = path.parent().unwrap_or(std::path::Path::new("."));
        tokio::fs::create_dir_all(parent)
            .await
            .map_err(|e| format!("create webhooks dir: {e}"))?;

        let doc = WebhooksFile {
            version: 1,
            registrations: regs
                .iter()
                .map(|r| WebhooksFileEntry {
                    id: r.id.clone(),
                    url: r.url.clone(),
                    event_types: r
                        .event_types
                        .as_ref()
                        .map(|set| set.iter().cloned().collect()),
                })
                .collect(),
        };

        let raw = serde_json::to_vec_pretty(&doc).map_err(|e| format!("encode webhooks: {e}"))?;
        let tmp = path.with_file_name(format!(
            "{}.tmp.{}",
            path.file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("webhooks.json"),
            Uuid::new_v4()
        ));
        tokio::fs::write(&tmp, raw)
            .await
            .map_err(|e| format!("write webhooks tmp: {e}"))?;
        tokio::fs::rename(&tmp, &path)
            .await
            .map_err(|e| format!("persist webhooks file: {e}"))?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let perms = std::fs::Permissions::from_mode(0o600);
            let _ = tokio::fs::set_permissions(&path, perms).await;
        }

        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct WebhookPayload {
    event_type: String,
    worker_fingerprint: String,
    timestamp: String,
    data: serde_json::Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct WebhooksFile {
    version: u32,
    #[serde(default)]
    registrations: Vec<WebhooksFileEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct WebhooksFileEntry {
    id: String,
    url: String,
    #[serde(default)]
    event_types: Option<Vec<String>>,
}

fn normalize_allowed_prefixes(raw: &[String]) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    for (idx, s) in raw.iter().enumerate() {
        let trimmed = s.trim();
        if trimmed.is_empty() {
            continue;
        }
        let url = Url::parse(trimmed).map_err(|e| format!("invalid allowed url prefix: {e}"))?;
        match url.scheme() {
            "http" | "https" => {}
            other => {
                return Err(format!(
                    "invalid allowed url prefix scheme: {other} (expected http or https)"
                ));
            }
        }
        if url.host_str().is_none() {
            return Err(format!("allowed url prefix #{idx} must include a host"));
        }
        out.push(url.to_string());
    }
    out.sort();
    out.dedup();
    Ok(out)
}

fn is_private_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_private_ipv4(v4),
        IpAddr::V6(v6) => is_private_ipv6(v6),
    }
}

fn is_private_ipv4(ip: Ipv4Addr) -> bool {
    let octets = ip.octets();
    if octets[0] == 127 {
        return true;
    }
    if octets[0] == 10 {
        return true;
    }
    if octets[0] == 192 && octets[1] == 168 {
        return true;
    }
    if octets[0] == 172 && (16..=31).contains(&octets[1]) {
        return true;
    }
    ip.is_unspecified() || ip.is_multicast() || ip.is_broadcast()
}

fn is_private_ipv6(ip: Ipv6Addr) -> bool {
    if ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() {
        return true;
    }
    // Unique local: fc00::/7
    if (ip.segments()[0] & 0xfe00) == 0xfc00 {
        return true;
    }
    // Link-local: fe80::/10
    if (ip.segments()[0] & 0xffc0) == 0xfe80 {
        return true;
    }
    false
}

fn host_is_obviously_local(host: &str) -> bool {
    let host = host.trim().trim_end_matches('.');
    host.eq_ignore_ascii_case("localhost") || host.ends_with(".localhost")
}

async fn validate_webhook_url(raw: &str, policy: &WebhookPolicy) -> Result<String, String> {
    validate_webhook_url_with_resolver(raw, policy, |host, port| {
        let host = host.to_string();
        Box::pin(async move { system_lookup_host(&host, port).await })
    })
    .await
}

async fn system_lookup_host(host: &str, port: u16) -> Result<Vec<SocketAddr>, String> {
    let addrs = tokio::time::timeout(
        Duration::from_secs(2),
        tokio::net::lookup_host((host, port)),
    )
    .await
    .map_err(|_| "dns lookup timed out".to_string())?
    .map_err(|e| format!("dns lookup failed: {e}"))?;
    Ok(addrs.collect())
}

type ResolveFuture =
    Pin<Box<dyn Future<Output = Result<Vec<SocketAddr>, String>> + Send + 'static>>;

async fn validate_webhook_url_with_resolver(
    raw: &str,
    policy: &WebhookPolicy,
    resolver: impl Fn(&str, u16) -> ResolveFuture,
) -> Result<String, String> {
    let raw = raw.trim();
    if raw.is_empty() {
        return Err("url is required".to_string());
    }
    let url = Url::parse(raw).map_err(|e| format!("invalid url: {e}"))?;
    match url.scheme() {
        "http" | "https" => {}
        other => {
            return Err(format!(
                "unsupported url scheme: {other} (expected http or https)"
            ));
        }
    }
    if url.host_str().is_none() {
        return Err("url must include a host".to_string());
    }
    if url.fragment().is_some() {
        return Err("url must not include a fragment".to_string());
    }

    let canon = url.to_string();
    let allowlisted = policy.allowed_url_prefixes.is_empty()
        || policy
            .allowed_url_prefixes
            .iter()
            .any(|p| canon.starts_with(p));
    if !allowlisted {
        return Err("webhook url is not allowlisted".to_string());
    }
    let allow_private = !policy.allowed_url_prefixes.is_empty();

    let host = url.host_str().unwrap_or("");
    if host_is_obviously_local(host) && !allow_private {
        return Err("webhook host is a private address".to_string());
    }

    if let Ok(ip) = host.parse::<IpAddr>() {
        if is_private_ip(ip) && !allow_private {
            return Err("webhook host is a private address".to_string());
        }
        return Ok(canon);
    }

    // Hostname: resolve and reject if it maps to any private IP.
    let port = url
        .port_or_known_default()
        .unwrap_or_else(|| if url.scheme() == "https" { 443 } else { 80 });
    let addrs = resolver(host, port).await?;

    let mut any = false;
    for addr in addrs {
        any = true;
        if is_private_ip(addr.ip()) && !allow_private {
            return Err("webhook host resolves to a private address".to_string());
        }
    }
    if !any {
        return Err("dns lookup returned no addresses".to_string());
    }

    Ok(canon)
}

fn normalize_event_types(raw: Option<&[String]>) -> Result<Option<BTreeSet<String>>, String> {
    let Some(raw) = raw else {
        return Ok(None);
    };
    if raw.is_empty() {
        return Ok(None);
    }

    let mut out = BTreeSet::new();
    for t in raw {
        let v = t.trim();
        if v.is_empty() {
            continue;
        }
        if !KNOWN_EVENT_TYPES.contains(&v) {
            return Err(format!("unknown event_type: {v}"));
        }
        out.insert(v.to_string());
    }
    if out.is_empty() {
        Ok(None)
    } else {
        Ok(Some(out))
    }
}

fn event_types_to_vec(set: Option<BTreeSet<String>>) -> Vec<String> {
    match set {
        None => KNOWN_EVENT_TYPES.iter().map(|s| s.to_string()).collect(),
        Some(s) => s.into_iter().collect(),
    }
}

fn now_rfc3339() -> String {
    OffsetDateTime::now_utc()
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_string())
}

async fn post_signed_webhook(
    client: &Client,
    identity: &DeviceIdentity,
    url: &str,
    payload: &WebhookPayload,
) -> Result<(), String> {
    let parsed = Url::parse(url).map_err(|e| format!("parse url: {e}"))?;
    let path = match parsed.query() {
        Some(q) => format!("{}?{q}", parsed.path()),
        None => parsed.path().to_string(),
    };
    let body = serde_json::to_vec(payload).map_err(|e| format!("encode json: {e}"))?;
    let ts = now_rfc3339();
    let nonce = Uuid::new_v4().to_string();
    let content_type = "application/json";

    let msg = clawmesh_types::signing_message("POST", &path, &ts, &nonce, content_type, &body);
    let sig = identity.signing_key.sign(&msg);
    let sig_b64 = base64::engine::general_purpose::STANDARD.encode(sig.to_bytes());

    let resp = client
        .post(parsed)
        .header(HEADER_FP, &identity.fingerprint)
        .header(HEADER_TS, &ts)
        .header(HEADER_NONCE, &nonce)
        .header(HEADER_SIG, sig_b64)
        .header(reqwest::header::CONTENT_TYPE, content_type)
        .body(body)
        .send()
        .await
        .map_err(|e| format!("send webhook: {e}"))?;

    if !resp.status().is_success() {
        let status = resp.status();
        let text = resp.text().await.unwrap_or_default();
        let text = truncate_text(&text, 500);
        return Err(format!("webhook rejected: status={status} body={text:?}"));
    }
    Ok(())
}

async fn post_signed_webhook_with_retry(
    client: &Client,
    identity: &DeviceIdentity,
    url: &str,
    payload: &WebhookPayload,
) -> Result<(), String> {
    let mut last_err: Option<String> = None;
    for attempt in 0..=MAX_RETRIES {
        match post_signed_webhook(client, identity, url, payload).await {
            Ok(()) => return Ok(()),
            Err(e) => {
                last_err = Some(e);
                if attempt >= MAX_RETRIES {
                    break;
                }
                let delay = retry_delay_for_attempt(attempt);
                tokio::time::sleep(delay).await;
            }
        }
    }
    Err(last_err.unwrap_or_else(|| "webhook delivery failed".to_string()))
}

fn retry_delay_for_attempt(attempt: u32) -> Duration {
    // Keep unit tests fast; production uses exponential backoff.
    if cfg!(test) {
        return Duration::from_millis(10);
    }
    match attempt {
        0 => Duration::from_secs(1),
        1 => Duration::from_secs(4),
        _ => Duration::from_secs(16),
    }
}

fn truncate_text(s: &str, max: usize) -> String {
    if s.len() <= max {
        return s.to_string();
    }
    let mut out = s.chars().take(max).collect::<String>();
    out.push('…');
    out
}

fn mask_url_prefix(raw: &str) -> String {
    let raw = raw.trim();
    if let Ok(url) = Url::parse(raw) {
        let host = url.host_str().unwrap_or("");
        let mut base = format!("{}://{}", url.scheme(), host);
        if let Some(port) = url.port() {
            base.push_str(&format!(":{port}"));
        }
        // Do not include the full path/query in logs or list output: webhook URLs often embed
        // secrets (tokens) in the path. Show only an origin prefix.
        if url.path() != "/" || url.query().is_some() {
            base.push_str("/…");
        }
        return truncate_text(&base, 64);
    }
    truncate_text(raw, 64)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::fingerprint_for_key;
    use axum::extract::State;
    use axum::http::{HeaderMap, StatusCode, Uri};
    use axum::routing::post;
    use axum::{Router, body::Bytes};
    use ed25519_dalek::{Signature, SigningKey, VerifyingKey};
    use rand_core::OsRng;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::sync::{Mutex, oneshot};

    #[tokio::test]
    async fn validate_webhook_url_rejects_bad_schemes() {
        let policy = WebhookPolicy {
            allowed_url_prefixes: Vec::new(),
        };
        assert!(validate_webhook_url("", &policy).await.is_err());
        assert!(
            validate_webhook_url("file:///tmp/x", &policy)
                .await
                .is_err()
        );
        assert!(
            validate_webhook_url("ftp://example.com/hook", &policy)
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn validate_webhook_url_rejects_private_addresses() {
        let policy = WebhookPolicy {
            allowed_url_prefixes: Vec::new(),
        };
        assert!(
            validate_webhook_url("http://127.0.0.1:1234/hook", &policy)
                .await
                .is_err()
        );
        assert!(
            validate_webhook_url("http://10.0.0.1/hook", &policy)
                .await
                .is_err()
        );
        assert!(
            validate_webhook_url("http://172.16.0.1/hook", &policy)
                .await
                .is_err()
        );
        assert!(
            validate_webhook_url("http://172.31.255.255/hook", &policy)
                .await
                .is_err()
        );
        assert!(
            validate_webhook_url("http://192.168.1.1/hook", &policy)
                .await
                .is_err()
        );
        assert!(
            validate_webhook_url("http://[::1]/hook", &policy)
                .await
                .is_err()
        );
        assert!(
            validate_webhook_url("http://[fc00::1]/hook", &policy)
                .await
                .is_err()
        );
        assert!(
            validate_webhook_url("http://[fe80::1]/hook", &policy)
                .await
                .is_err()
        );

        // Public IP literal should be allowed.
        assert!(
            validate_webhook_url("https://1.1.1.1/hook", &policy)
                .await
                .is_ok()
        );
    }

    #[tokio::test]
    async fn validate_webhook_url_rejects_localhost_domains() {
        let policy = WebhookPolicy {
            allowed_url_prefixes: Vec::new(),
        };
        assert!(
            validate_webhook_url("http://localhost/hook", &policy)
                .await
                .is_err()
        );
        assert!(
            validate_webhook_url("http://foo.localhost/hook", &policy)
                .await
                .is_err()
        );
        assert!(
            validate_webhook_url("http://localhost./hook", &policy)
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn validate_webhook_url_rejects_hostname_that_resolves_private() {
        let policy = WebhookPolicy {
            allowed_url_prefixes: Vec::new(),
        };
        let resolver = |_host: &str, port: u16| -> ResolveFuture {
            Box::pin(async move { Ok(vec![SocketAddr::from(([127, 0, 0, 1], port))]) })
        };
        let err = validate_webhook_url_with_resolver("http://example.com/hook", &policy, resolver)
            .await
            .unwrap_err();
        assert!(err.contains("resolves to a private address"));
    }

    #[tokio::test]
    async fn validate_webhook_url_rejects_hostname_when_any_ip_is_private() {
        let policy = WebhookPolicy {
            allowed_url_prefixes: Vec::new(),
        };
        let resolver = |_host: &str, port: u16| -> ResolveFuture {
            Box::pin(async move {
                Ok(vec![
                    SocketAddr::from(([1, 1, 1, 1], port)),
                    SocketAddr::from(([10, 0, 0, 1], port)),
                ])
            })
        };
        let err = validate_webhook_url_with_resolver("http://example.com/hook", &policy, resolver)
            .await
            .unwrap_err();
        assert!(err.contains("resolves to a private address"));
    }

    #[tokio::test]
    async fn validate_webhook_url_allows_hostname_that_resolves_public() {
        let policy = WebhookPolicy {
            allowed_url_prefixes: Vec::new(),
        };
        let resolver = |_host: &str, port: u16| -> ResolveFuture {
            Box::pin(async move { Ok(vec![SocketAddr::from(([1, 1, 1, 1], port))]) })
        };
        assert!(
            validate_webhook_url_with_resolver("http://example.com/hook", &policy, resolver)
                .await
                .is_ok()
        );
    }

    #[tokio::test]
    async fn validate_webhook_url_enforces_allowlist_prefix() {
        let policy = WebhookPolicy {
            allowed_url_prefixes: vec!["https://1.1.1.1/".to_string()],
        };
        // allowlisted
        assert!(
            validate_webhook_url("https://1.1.1.1/hook", &policy)
                .await
                .is_ok()
        );
        // not allowlisted
        assert!(
            validate_webhook_url("https://8.8.8.8/hook", &policy)
                .await
                .is_err()
        );
    }

    #[test]
    fn normalize_event_types_supports_all_default() {
        assert!(normalize_event_types(None).unwrap().is_none());
        assert!(normalize_event_types(Some(&[])).unwrap().is_none());
    }

    #[test]
    fn normalize_event_types_rejects_unknown() {
        let raw = vec!["job.completed".to_string(), "nope".to_string()];
        assert!(normalize_event_types(Some(&raw)).is_err());
    }

    fn test_identity() -> Arc<DeviceIdentity> {
        let signing_key = SigningKey::generate(&mut OsRng);
        let verifying_key = signing_key.verifying_key();
        Arc::new(DeviceIdentity {
            signing_key,
            verifying_key,
            fingerprint: fingerprint_for_key(&verifying_key),
        })
    }

    #[tokio::test]
    async fn register_list_deregister_persists() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("webhooks.json");
        let id = test_identity();

        let policy = WebhookPolicy {
            allowed_url_prefixes: vec!["http://127.0.0.1:1234/".to_string()],
        };
        let manager = WebhookManager::new(Arc::clone(&id), policy.clone(), file.clone())
            .await
            .unwrap();

        let resp = manager
            .register(RegisterWebhookRequest {
                url: "http://127.0.0.1:1234/hook?token=secret".to_string(),
                event_types: Some(vec![EVENT_JOB_COMPLETED.to_string()]),
            })
            .await
            .unwrap();
        assert!(resp.registered);
        assert!(!resp.id.trim().is_empty());

        let list = manager.list_masked().await;
        assert_eq!(list.len(), 1);
        assert!(list[0].url_prefix.contains("127.0.0.1"));
        assert!(list[0].url_prefix.ends_with("/…"));

        // Restart should load from disk.
        let manager2 = WebhookManager::new(Arc::clone(&id), policy, file)
            .await
            .unwrap();
        assert_eq!(manager2.list_masked().await.len(), 1);

        let ok = manager2.deregister(&resp.id).await;
        assert!(ok);
        assert!(manager2.list_masked().await.is_empty());
    }

    #[derive(Clone)]
    struct HookState {
        verifying_key: VerifyingKey,
        calls: Arc<AtomicUsize>,
        payloads: Arc<Mutex<Vec<WebhookPayload>>>,
        fail_first: bool,
    }

    async fn hook_handler(
        State(st): State<HookState>,
        headers: HeaderMap,
        uri: Uri,
        body: Bytes,
    ) -> (StatusCode, &'static str) {
        let path = uri
            .path_and_query()
            .map(|pq| pq.as_str())
            .unwrap_or_else(|| uri.path());

        let ts = headers
            .get(HEADER_TS)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        let nonce = headers
            .get(HEADER_NONCE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        let sig_b64 = headers
            .get(HEADER_SIG)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        let fp = headers
            .get(HEADER_FP)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");

        let content_type = headers
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        let msg = clawmesh_types::signing_message("POST", path, ts, nonce, content_type, &body);

        let sig_bytes = match base64::engine::general_purpose::STANDARD.decode(sig_b64.as_bytes()) {
            Ok(b) => b,
            Err(_) => return (StatusCode::BAD_REQUEST, "bad signature"),
        };
        let Ok(sig_arr) = <[u8; 64]>::try_from(sig_bytes.as_slice()) else {
            return (StatusCode::BAD_REQUEST, "bad signature");
        };
        let sig = Signature::from_bytes(&sig_arr);
        if st.verifying_key.verify_strict(&msg, &sig).is_err() {
            return (StatusCode::UNAUTHORIZED, "signature invalid");
        }
        if fp.trim().is_empty() {
            return (StatusCode::BAD_REQUEST, "missing fingerprint");
        }

        let payload: WebhookPayload = match serde_json::from_slice(&body) {
            Ok(p) => p,
            Err(_) => return (StatusCode::BAD_REQUEST, "bad payload"),
        };
        st.payloads.lock().await.push(payload);

        let n = st.calls.fetch_add(1, Ordering::SeqCst);
        if st.fail_first && n == 0 {
            (StatusCode::INTERNAL_SERVER_ERROR, "fail")
        } else {
            (StatusCode::OK, "ok")
        }
    }

    async fn start_hook_server(state: HookState) -> (String, oneshot::Sender<()>) {
        let app = Router::new()
            .route("/hook", post(hook_handler))
            .with_state(state);

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let url = format!("http://{}:{}/hook", addr.ip(), addr.port());

        let (tx, rx) = oneshot::channel::<()>();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app)
                .with_graceful_shutdown(async move {
                    let _ = rx.await;
                })
                .await;
        });
        (url, tx)
    }

    #[tokio::test]
    async fn notify_job_delivers_and_retries() {
        let id = test_identity();
        let verifying_key = id.verifying_key;

        let calls = Arc::new(AtomicUsize::new(0));
        let payloads = Arc::new(Mutex::new(Vec::new()));
        let (url, shutdown) = start_hook_server(HookState {
            verifying_key,
            calls: Arc::clone(&calls),
            payloads: Arc::clone(&payloads),
            fail_first: true,
        })
        .await;

        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("webhooks.json");
        let policy = WebhookPolicy {
            allowed_url_prefixes: vec![format!("{}/", url.rsplit_once('/').unwrap().0)],
        };
        let manager = WebhookManager::new(Arc::clone(&id), policy, file)
            .await
            .unwrap();

        manager
            .register(RegisterWebhookRequest {
                url: url.clone(),
                event_types: Some(vec![EVENT_JOB_COMPLETED.to_string()]),
            })
            .await
            .unwrap();

        manager.notify_job(&clawmesh_types::JobResult {
            job_id: "job_test".to_string(),
            status: clawmesh_types::JobStatus::Completed,
            evidence_head_hash: "sha256:x".to_string(),
            outcomes: Vec::new(),
        });

        // Wait for delivery with retry.
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if calls.load(Ordering::SeqCst) >= 2 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("webhook delivery did not occur");

        let got = payloads.lock().await.clone();
        assert!(!got.is_empty());
        assert_eq!(got[0].event_type, EVENT_JOB_COMPLETED);

        let _ = shutdown.send(());
    }
}
