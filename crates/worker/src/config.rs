// SPDX-License-Identifier: MIT

use std::path::{Path, PathBuf};
use std::time::Duration;

use directories::BaseDirs;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExecutorMode {
    Mock,
    PlaywrightNode,
}

impl ExecutorMode {
    fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "mock" => Some(Self::Mock),
            "playwright" | "playwright-node" | "playwright_node" => Some(Self::PlaywrightNode),
            _ => None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct Config {
    pub bind: String,
    pub tls_cert: Option<PathBuf>,
    pub tls_key: Option<PathBuf>,
    pub tls_client_ca: Option<PathBuf>,
    pub home_dir: PathBuf,
    pub key_passphrase: Option<String>,
    pub require_key_encryption: bool,
    pub key_file: PathBuf,
    pub public_key_file: PathBuf,
    pub peers_file: PathBuf,
    pub webhooks_file: PathBuf,
    pub web_ui_dir: Option<PathBuf>,
    pub audit_log_file: PathBuf,
    pub evidence_dir: PathBuf,
    pub evidence_retention_days: Option<u64>,
    pub evidence_compress_after_bytes: usize,
    pub audit_rotate_max_bytes: u64,
    pub audit_rotate_keep: usize,
    pub max_actions_per_job: usize,
    pub max_evidence_records_per_job: usize,
    pub plan_ttl: Duration,
    pub nonce_ttl: Duration,
    pub timestamp_tolerance: Duration,
    pub job_timeout: Duration,
    pub max_request_body_bytes: usize,
    pub metrics_enabled: bool,
    pub webhooks_enabled: bool,
    pub webhooks_allowed_url_prefixes: Vec<String>,
    pub layer_c_enabled: bool,
    pub executor: ExecutorMode,
    pub node_binary: String,
    pub agent_browser_dir: PathBuf,
    pub browser_path: Option<PathBuf>,
    pub browser_sha256: Option<String>,
    pub browser_pool_size: usize,
    pub browser_idle_timeout: Duration,
    pub key_rotate_requires_local_approval: bool,
    pub pair_challenge_secret: Option<String>,
    pub pair_pending_capacity: usize,
    pub pair_rate_limit_capacity: usize,
    pub pair_rate_limit_window: Duration,
    pub fingerprint_rate_limit_capacity: usize,
    pub fingerprint_rate_limit_window: Duration,
}

#[derive(Debug, Clone)]
pub struct HotReloadableConfig {
    pub pair_rate_limit_capacity: usize,
    pub pair_rate_limit_window: Duration,
    pub fingerprint_rate_limit_capacity: usize,
    pub fingerprint_rate_limit_window: Duration,
    pub evidence_retention_days: Option<u64>,
    pub audit_rotate_max_bytes: u64,
    pub audit_rotate_keep: usize,
    pub layer_c_enabled: bool,
    pub metrics_enabled: bool,
    pub max_request_body_bytes: usize,
}

impl HotReloadableConfig {
    pub fn from_config(config: &Config) -> Self {
        Self {
            pair_rate_limit_capacity: config.pair_rate_limit_capacity,
            pair_rate_limit_window: config.pair_rate_limit_window,
            fingerprint_rate_limit_capacity: config.fingerprint_rate_limit_capacity,
            fingerprint_rate_limit_window: config.fingerprint_rate_limit_window,
            evidence_retention_days: config.evidence_retention_days,
            audit_rotate_max_bytes: config.audit_rotate_max_bytes,
            audit_rotate_keep: config.audit_rotate_keep,
            layer_c_enabled: config.layer_c_enabled,
            metrics_enabled: config.metrics_enabled,
            max_request_body_bytes: config.max_request_body_bytes,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct ConfigFile {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    bind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    tls_cert: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    tls_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    tls_client_ca: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    require_key_encryption: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    plan_ttl_seconds: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    nonce_ttl_seconds: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    timestamp_tolerance_seconds: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    job_timeout_seconds: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    max_request_body_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    metrics_enabled: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    webhooks_enabled: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    webhooks_allowed_url_prefixes: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    webhooks_file: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    web_ui_dir: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    layer_c_enabled: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    executor: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    node_binary: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    agent_browser_dir: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    browser_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    browser_allowed_sha256: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    browser_pool_size: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    browser_idle_timeout_seconds: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    evidence_retention_days: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    evidence_compress_after_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    audit_rotate_max_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    audit_rotate_keep: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pair_pending_capacity: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pair_rate_limit_capacity: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pair_rate_limit_window_seconds: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    fingerprint_rate_limit_capacity: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    fingerprint_rate_limit_window_seconds: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    key_rotate_requires_local_approval: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pair_challenge_secret: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    max_actions_per_job: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    max_evidence_records_per_job: Option<usize>,
}

impl Config {
    pub async fn load() -> Result<Self, std::io::Error> {
        let base_dirs =
            BaseDirs::new().ok_or_else(|| std::io::Error::other("no home directory"))?;
        let home_dir = std::env::var_os("CLAWMESH_HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|| base_dirs.home_dir().join(".clawmesh"));

        Self::load_from_home_dir(home_dir).await
    }

    pub async fn load_from_home_dir(home_dir: PathBuf) -> Result<Self, std::io::Error> {
        let config_file_path = home_dir.join("config.yml");
        let config_file = if tokio::fs::try_exists(&config_file_path).await? {
            let raw = tokio::fs::read_to_string(&config_file_path).await?;
            serde_yaml::from_str::<ConfigFile>(&raw).unwrap_or_default()
        } else {
            ConfigFile::default()
        };

        let bind = std::env::var("CLAWMESH_BIND")
            .ok()
            .or(config_file.bind)
            .unwrap_or_else(|| "127.0.0.1:9340".to_string());

        let tls_cert = std::env::var("CLAWMESH_TLS_CERT")
            .ok()
            .or(config_file.tls_cert)
            .map(|s| expand_path(&s));
        let tls_key = std::env::var("CLAWMESH_TLS_KEY")
            .ok()
            .or(config_file.tls_key)
            .map(|s| expand_path(&s));
        let tls_client_ca = std::env::var("CLAWMESH_TLS_CLIENT_CA")
            .ok()
            .or(config_file.tls_client_ca)
            .map(|s| expand_path(&s));
        let (tls_cert, tls_key) = match (tls_cert, tls_key) {
            (None, None) => (None, None),
            (Some(cert), Some(key)) => (Some(cert), Some(key)),
            _ => {
                return Err(std::io::Error::other(
                    "tls_cert and tls_key must both be set (or both omitted)",
                ));
            }
        };

        if tls_client_ca.is_some() && (tls_cert.is_none() || tls_key.is_none()) {
            return Err(std::io::Error::other(
                "tls_client_ca requires tls_cert and tls_key (enable HTTPS first)",
            ));
        }

        let key_passphrase = std::env::var("CLAWMESH_KEY_PASSPHRASE")
            .ok()
            .and_then(|s| (!s.is_empty()).then_some(s));
        let require_key_encryption = std::env::var("CLAWMESH_REQUIRE_KEY_ENCRYPTION")
            .ok()
            .and_then(|s| parse_bool(&s))
            .unwrap_or(config_file.require_key_encryption.unwrap_or(false));

        let executor = std::env::var("CLAWMESH_EXECUTOR")
            .ok()
            .or(config_file.executor)
            .and_then(|raw| ExecutorMode::parse(&raw))
            .unwrap_or(ExecutorMode::Mock);

        let node_binary = std::env::var("CLAWMESH_NODE")
            .ok()
            .or(config_file.node_binary)
            .unwrap_or_else(|| "node".to_string());

        let agent_browser_dir = std::env::var("CLAWMESH_AGENT_BROWSER_DIR")
            .ok()
            .or(config_file.agent_browser_dir)
            .map(|s| expand_path(&s))
            .unwrap_or_else(|| home_dir.join("agent-browser"));

        let browser_pool_size = std::env::var("CLAWMESH_BROWSER_POOL_SIZE")
            .ok()
            .and_then(|s| s.parse::<usize>().ok())
            .unwrap_or(config_file.browser_pool_size.unwrap_or(1))
            .max(1);
        let browser_idle_timeout = Duration::from_secs(
            std::env::var("CLAWMESH_BROWSER_IDLE_TIMEOUT_SECONDS")
                .ok()
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(config_file.browser_idle_timeout_seconds.unwrap_or(300))
                .max(1),
        );

        let browser_path = std::env::var("CLAWMESH_BROWSER_PATH")
            .ok()
            .or(config_file.browser_path)
            .map(|s| expand_path(&s));

        let evidence_retention_days = match std::env::var("CLAWMESH_EVIDENCE_RETENTION_DAYS").ok() {
            Some(raw) => Some(raw.parse::<u64>().map_err(|_| {
                std::io::Error::other("CLAWMESH_EVIDENCE_RETENTION_DAYS must be an integer")
            })?),
            None => config_file.evidence_retention_days,
        };

        let plan_ttl = Duration::from_secs(config_file.plan_ttl_seconds.unwrap_or(300));
        // Replay window: nonce TTL should generally match (or exceed) the timestamp tolerance
        // window. If nonce_ttl is much larger than timestamp_tolerance, we keep extra entries
        // that can never be replayed successfully. Default is aligned to the tolerance.
        let nonce_ttl = Duration::from_secs(config_file.nonce_ttl_seconds.unwrap_or(30));
        let timestamp_tolerance =
            Duration::from_secs(config_file.timestamp_tolerance_seconds.unwrap_or(30));
        let job_timeout = match std::env::var("CLAWMESH_JOB_TIMEOUT_SECONDS").ok() {
            Some(raw) => Duration::from_secs(raw.parse::<u64>().map_err(|_| {
                std::io::Error::other("CLAWMESH_JOB_TIMEOUT_SECONDS must be an integer (seconds)")
            })?),
            None => Duration::from_secs(config_file.job_timeout_seconds.unwrap_or(120)),
        };
        let max_request_body_bytes = match std::env::var("CLAWMESH_MAX_REQUEST_BODY_BYTES").ok() {
            Some(raw) => raw.parse::<u64>().map_err(|_| {
                std::io::Error::other("CLAWMESH_MAX_REQUEST_BODY_BYTES must be an integer (bytes)")
            })? as usize,
            None => config_file
                .max_request_body_bytes
                .unwrap_or(2 * 1024 * 1024) as usize,
        };
        let evidence_compress_after_bytes = config_file
            .evidence_compress_after_bytes
            .unwrap_or(50 * 1024 * 1024) as usize;
        let audit_rotate_max_bytes = config_file
            .audit_rotate_max_bytes
            .unwrap_or(50 * 1024 * 1024);
        let audit_rotate_keep = config_file.audit_rotate_keep.unwrap_or(5);
        let pair_pending_capacity = config_file.pair_pending_capacity.unwrap_or(256);
        let pair_rate_limit_capacity = config_file.pair_rate_limit_capacity.unwrap_or(30);
        let pair_rate_limit_window =
            Duration::from_secs(config_file.pair_rate_limit_window_seconds.unwrap_or(60));
        let fingerprint_rate_limit_capacity =
            match std::env::var("CLAWMESH_FINGERPRINT_RATE_LIMIT_CAPACITY").ok() {
                Some(raw) => raw.parse::<usize>().map_err(|_| {
                    std::io::Error::other(
                        "CLAWMESH_FINGERPRINT_RATE_LIMIT_CAPACITY must be an integer",
                    )
                })?,
                None => config_file.fingerprint_rate_limit_capacity.unwrap_or(100),
            };
        let fingerprint_rate_limit_window = Duration::from_secs(
            std::env::var("CLAWMESH_FINGERPRINT_RATE_LIMIT_WINDOW_SECONDS")
                .ok()
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(
                    config_file
                        .fingerprint_rate_limit_window_seconds
                        .unwrap_or(60),
                )
                .max(1),
        );

        let layer_c_enabled = config_file.layer_c_enabled.unwrap_or(false);
        let metrics_enabled = std::env::var("CLAWMESH_METRICS_ENABLED")
            .ok()
            .and_then(|s| parse_bool(&s))
            .unwrap_or(config_file.metrics_enabled.unwrap_or(false));
        let webhooks_enabled = std::env::var("CLAWMESH_WEBHOOKS_ENABLED")
            .ok()
            .and_then(|s| parse_bool(&s))
            .unwrap_or(config_file.webhooks_enabled.unwrap_or(false));
        let webhooks_allowed_url_prefixes: Vec<String> =
            match std::env::var("CLAWMESH_WEBHOOKS_ALLOWED_URL_PREFIXES").ok() {
                Some(raw) => raw
                    .split(',')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect(),
                None => config_file
                    .webhooks_allowed_url_prefixes
                    .unwrap_or_default(),
            };

        let webhooks_file = std::env::var("CLAWMESH_WEBHOOKS_FILE")
            .ok()
            .or(config_file.webhooks_file)
            .map(|s| expand_path(&s))
            .unwrap_or_else(|| home_dir.join("webhooks.json"));

        let web_ui_dir = std::env::var("CLAWMESH_WEB_UI_DIR")
            .ok()
            .or(config_file.web_ui_dir)
            .map(|s| expand_path(&s));

        let key_rotate_requires_local_approval =
            std::env::var("CLAWMESH_KEY_ROTATE_REQUIRES_LOCAL_APPROVAL")
                .ok()
                .and_then(|s| parse_bool(&s))
                .unwrap_or(
                    config_file
                        .key_rotate_requires_local_approval
                        .unwrap_or(false),
                );

        let pair_challenge_secret = std::env::var("CLAWMESH_PAIR_CHALLENGE_SECRET")
            .ok()
            .or(config_file.pair_challenge_secret)
            .and_then(|s| {
                let trimmed = s.trim();
                (!trimmed.is_empty()).then_some(trimmed.to_string())
            });
        if let Some(secret) = pair_challenge_secret.as_ref()
            && secret.len() > 1024
        {
            return Err(std::io::Error::other(
                "pair_challenge_secret is too large (max 1024 chars)",
            ));
        }

        let key_file = home_dir.join("key.json");
        let public_key_file = home_dir.join("key.pub");
        let peers_file = home_dir.join("peers.yml");
        let max_actions_per_job = std::env::var("CLAWMESH_MAX_ACTIONS_PER_JOB")
            .ok()
            .and_then(|s| s.parse::<usize>().ok())
            .unwrap_or(config_file.max_actions_per_job.unwrap_or(100))
            .clamp(1, 10_000);
        let max_evidence_records_per_job = std::env::var("CLAWMESH_MAX_EVIDENCE_RECORDS_PER_JOB")
            .ok()
            .and_then(|s| s.parse::<usize>().ok())
            .unwrap_or(config_file.max_evidence_records_per_job.unwrap_or(200))
            .clamp(1, 50_000);
        let audit_log_file = home_dir.join("audit").join("audit.jsonl");
        let evidence_dir = home_dir.join("evidence");

        tokio::fs::create_dir_all(&home_dir).await?;
        tokio::fs::create_dir_all(parent_dir(&audit_log_file)).await?;
        tokio::fs::create_dir_all(&evidence_dir).await?;
        tokio::fs::create_dir_all(&agent_browser_dir).await?;

        if let Some(dir) = web_ui_dir.as_ref() {
            let meta = tokio::fs::metadata(dir).await.map_err(|_| {
                std::io::Error::other(format!(
                    "web_ui_dir not found: {}\nHint: set web_ui_dir to the built web UI dist/ directory (run `npm -C web-ui install` and `npm -C web-ui run build`)",
                    dir.display()
                ))
            })?;
            if !meta.is_dir() {
                return Err(std::io::Error::other(format!(
                    "web_ui_dir is not a directory: {}",
                    dir.display()
                )));
            }

            let index = dir.join("index.html");
            if !tokio::fs::try_exists(&index).await? {
                return Err(std::io::Error::other(format!(
                    "web_ui_dir is missing index.html: {}\nHint: run `npm -C web-ui run build` and point web_ui_dir at web-ui/dist",
                    index.display()
                )));
            }
        }

        if let Some(cert_path) = tls_cert.as_ref()
            && !tokio::fs::try_exists(cert_path).await?
        {
            return Err(std::io::Error::other(format!(
                "tls_cert file not found: {}",
                cert_path.display()
            )));
        }
        if let Some(key_path) = tls_key.as_ref()
            && !tokio::fs::try_exists(key_path).await?
        {
            return Err(std::io::Error::other(format!(
                "tls_key file not found: {}",
                key_path.display()
            )));
        }
        if let Some(ca_path) = tls_client_ca.as_ref()
            && !tokio::fs::try_exists(ca_path).await?
        {
            return Err(std::io::Error::other(format!(
                "tls_client_ca file not found: {}",
                ca_path.display()
            )));
        }

        if !tokio::fs::try_exists(&config_file_path).await? {
            let minimal = ConfigFile {
                bind: Some(bind.clone()),
                tls_cert: tls_cert.as_ref().map(|p| p.to_string_lossy().to_string()),
                tls_key: tls_key.as_ref().map(|p| p.to_string_lossy().to_string()),
                tls_client_ca: tls_client_ca
                    .as_ref()
                    .map(|p| p.to_string_lossy().to_string()),
                require_key_encryption: Some(require_key_encryption).filter(|v| *v),
                plan_ttl_seconds: Some(plan_ttl.as_secs()),
                nonce_ttl_seconds: Some(nonce_ttl.as_secs()),
                timestamp_tolerance_seconds: Some(timestamp_tolerance.as_secs()),
                job_timeout_seconds: Some(job_timeout.as_secs()),
                max_request_body_bytes: Some(max_request_body_bytes as u64),
                metrics_enabled: Some(metrics_enabled).filter(|v| *v),
                webhooks_enabled: Some(webhooks_enabled).filter(|v| *v),
                webhooks_allowed_url_prefixes: Some(webhooks_allowed_url_prefixes.clone())
                    .filter(|v| !v.is_empty()),
                webhooks_file: Some(webhooks_file.to_string_lossy().to_string())
                    .filter(|_| webhooks_file != home_dir.join("webhooks.json")),
                web_ui_dir: web_ui_dir.as_ref().map(|p| p.to_string_lossy().to_string()),
                layer_c_enabled: Some(layer_c_enabled),
                executor: Some(match executor {
                    ExecutorMode::Mock => "mock".to_string(),
                    ExecutorMode::PlaywrightNode => "playwright".to_string(),
                }),
                node_binary: Some(node_binary.clone()),
                agent_browser_dir: Some(agent_browser_dir.to_string_lossy().to_string()),
                browser_path: browser_path
                    .as_ref()
                    .map(|p| p.to_string_lossy().to_string()),
                browser_allowed_sha256: config_file.browser_allowed_sha256.clone(),
                browser_pool_size: Some(browser_pool_size),
                browser_idle_timeout_seconds: Some(browser_idle_timeout.as_secs()),
                evidence_retention_days,
                evidence_compress_after_bytes: Some(evidence_compress_after_bytes as u64),
                audit_rotate_max_bytes: Some(audit_rotate_max_bytes),
                audit_rotate_keep: Some(audit_rotate_keep),
                pair_pending_capacity: Some(pair_pending_capacity),
                pair_rate_limit_capacity: Some(pair_rate_limit_capacity),
                pair_rate_limit_window_seconds: Some(pair_rate_limit_window.as_secs()),
                fingerprint_rate_limit_capacity: Some(fingerprint_rate_limit_capacity),
                fingerprint_rate_limit_window_seconds: Some(
                    fingerprint_rate_limit_window.as_secs(),
                ),
                key_rotate_requires_local_approval: Some(key_rotate_requires_local_approval)
                    .filter(|v| *v),
                pair_challenge_secret: None,
                max_actions_per_job: Some(max_actions_per_job).filter(|v| *v != 100),
                max_evidence_records_per_job: Some(max_evidence_records_per_job)
                    .filter(|v| *v != 200),
            };
            let raw = serde_yaml::to_string(&minimal).unwrap_or_default();
            tokio::fs::write(&config_file_path, raw).await?;
        }

        let browser_sha256 = if executor == ExecutorMode::PlaywrightNode {
            let Some(browser_path) = browser_path.as_ref() else {
                return Err(std::io::Error::other(
                    "executor=playwright requires browser_path (set CLAWMESH_BROWSER_PATH or config.yml browser_path)",
                ));
            };
            let expected = config_file.browser_allowed_sha256.unwrap_or_default();
            if expected.is_empty() {
                return Err(std::io::Error::other(
                    "executor=playwright requires browser_allowed_sha256 (pin a trusted browser binary hash in config.yml)",
                ));
            }

            let sha = sha256_file_hex(browser_path)
                .await
                .map_err(std::io::Error::other)?;
            let sha_lc = sha.to_ascii_lowercase();
            let ok = expected
                .iter()
                .any(|e| e.trim().to_ascii_lowercase() == sha_lc);
            if !ok {
                return Err(std::io::Error::other(format!(
                    "browser SHA-256 not allowlisted.\ncomputed: {sha}\nconfig: browser_allowed_sha256={expected:?}",
                )));
            }

            let runner = agent_browser_dir.join("runner.mjs");
            if !tokio::fs::try_exists(&runner).await? {
                return Err(std::io::Error::other(format!(
                    "executor=playwright requires runner.mjs in agent_browser_dir: {}",
                    runner.display()
                )));
            }
            let node_modules = agent_browser_dir.join("node_modules");
            let node_modules_meta = tokio::fs::metadata(&node_modules).await.map_err(|_| {
                std::io::Error::other(format!(
                    "executor=playwright requires node_modules in agent_browser_dir: {}\nHint: run `cd {}` and then `npm ci --ignore-scripts`",
                    node_modules.display(),
                    agent_browser_dir.display()
                ))
            })?;
            if !node_modules_meta.is_dir() {
                return Err(std::io::Error::other(format!(
                    "executor=playwright requires node_modules directory in agent_browser_dir: {}",
                    node_modules.display()
                )));
            }
            Some(sha)
        } else {
            None
        };

        Ok(Self {
            bind,
            tls_cert,
            tls_key,
            tls_client_ca,
            home_dir,
            key_passphrase,
            require_key_encryption,
            key_file,
            public_key_file,
            peers_file,
            webhooks_file,
            web_ui_dir,
            audit_log_file,
            evidence_dir,
            evidence_retention_days,
            evidence_compress_after_bytes,
            audit_rotate_max_bytes,
            audit_rotate_keep,
            max_actions_per_job,
            max_evidence_records_per_job,
            plan_ttl,
            nonce_ttl,
            timestamp_tolerance,
            job_timeout,
            max_request_body_bytes,
            metrics_enabled,
            webhooks_enabled,
            webhooks_allowed_url_prefixes,
            layer_c_enabled,
            executor,
            node_binary,
            agent_browser_dir,
            browser_path,
            browser_sha256,
            browser_pool_size,
            browser_idle_timeout,
            key_rotate_requires_local_approval,
            pair_challenge_secret,
            pair_pending_capacity,
            pair_rate_limit_capacity,
            pair_rate_limit_window,
            fingerprint_rate_limit_capacity,
            fingerprint_rate_limit_window,
        })
    }

    pub fn validate_bind_address(&self) -> Result<(), String> {
        validate_bind_address(&self.bind)
    }
}

fn parent_dir(path: &Path) -> &Path {
    path.parent().unwrap_or(Path::new("."))
}

pub fn validate_bind_address(bind: &str) -> Result<(), String> {
    let (host, _port) = parse_bind_address(bind)?;

    if host == "127.0.0.1" || host == "::1" || host == "localhost" {
        return Ok(());
    }
    if host == "tailscale0" || host.starts_with("utun") {
        return Ok(());
    }
    if let Ok(addr) = host.parse::<std::net::Ipv4Addr>() {
        let octets = addr.octets();
        if octets[0] == 100 && (octets[1] & 0xC0) == 64 {
            return Ok(());
        }
    }

    Err(format!(
        "REFUSED: bind address '{host}' is not localhost or Tailscale.\n\
Allowed: 127.0.0.1, ::1, tailscale0, utun*, or 100.64.0.0/10.\n\
ClawMesh will NEVER bind to a public interface."
    ))
}

pub(crate) fn parse_bind_address(bind: &str) -> Result<(String, u16), String> {
    let (host_raw, port_raw) = if let Some(rest) = bind.strip_prefix('[') {
        let (host, rest) = rest
            .split_once(']')
            .ok_or_else(|| format!("invalid bind address (missing ']'): {bind}"))?;
        let port = rest
            .strip_prefix(':')
            .ok_or_else(|| format!("invalid bind address (missing port): {bind}"))?;
        (host, port)
    } else {
        let (host, port) = bind
            .rsplit_once(':')
            .ok_or_else(|| format!("invalid bind address: {bind}"))?;
        if host.contains(':') {
            return Err(format!(
                "invalid bind address: IPv6 must be bracketed like [::1]:9340 (got {bind})"
            ));
        }
        (host, port)
    };

    let port: u16 = port_raw
        .parse()
        .map_err(|_| format!("invalid port in bind address: {bind}"))?;
    Ok((host_raw.to_string(), port))
}

fn expand_path(raw: &str) -> PathBuf {
    let raw = raw.trim();
    if raw.starts_with("~/") {
        let base_dirs = BaseDirs::new();
        let user_home = base_dirs
            .as_ref()
            .map(|d| d.home_dir())
            .unwrap_or_else(|| Path::new("."));
        return user_home.join(raw.trim_start_matches("~/"));
    }
    PathBuf::from(raw)
}

fn parse_bool(raw: &str) -> Option<bool> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "y" | "on" => Some(true),
        "0" | "false" | "no" | "n" | "off" => Some(false),
        _ => None,
    }
}

async fn sha256_file_hex(path: &Path) -> Result<String, String> {
    use sha2::Digest as _;
    use sha2::Sha256;
    use tokio::io::AsyncReadExt;

    let mut f = tokio::fs::File::open(path)
        .await
        .map_err(|e| e.to_string())?;
    let mut hasher = Sha256::new();
    let mut buf = [0_u8; 1024 * 128];

    loop {
        let n = f.read(&mut buf).await.map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }

    Ok(hex::encode(hasher.finalize()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_bind_address_rejects_public() {
        assert!(validate_bind_address("0.0.0.0:9340").is_err());
        assert!(validate_bind_address("192.168.1.10:9340").is_err());
    }

    #[test]
    fn validate_bind_address_allows_localhost() {
        assert!(validate_bind_address("127.0.0.1:9340").is_ok());
        assert!(validate_bind_address("localhost:9340").is_ok());
        assert!(validate_bind_address("::1:9340").is_err());
        assert!(validate_bind_address("[::1]:9340").is_ok());
    }
}
