// SPDX-License-Identifier: MIT

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use base64::Engine as _;
use ed25519_dalek::{Signature, Signer as _, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use time::OffsetDateTime;
use tokio::io::AsyncReadExt;
use tokio::io::AsyncSeekExt;
use tokio::io::AsyncWriteExt;
use tokio::sync::Mutex;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEntry {
    pub timestamp: String,
    pub fingerprint: Option<String>,
    pub method: String,
    pub path: String,
    pub ok: bool,
    pub message: String,
    #[serde(default)]
    pub prev_hash: Option<String>,
    #[serde(default)]
    pub hash: Option<String>,
    #[serde(default)]
    pub signature: Option<String>,
}

#[derive(Debug, Default)]
struct WriteState {
    initialized: bool,
    last_hash: Option<String>,
}

#[derive(Debug)]
pub struct AuditLog {
    file: PathBuf,
    rotate_max_bytes: AtomicU64,
    rotate_keep: AtomicUsize,
    entries_total: AtomicU64,
    state: Mutex<WriteState>,
}

impl AuditLog {
    pub fn new(file: PathBuf, rotate_max_bytes: u64, rotate_keep: usize) -> Self {
        Self {
            file,
            rotate_max_bytes: AtomicU64::new(rotate_max_bytes),
            rotate_keep: AtomicUsize::new(rotate_keep),
            entries_total: AtomicU64::new(0),
            state: Mutex::new(WriteState::default()),
        }
    }

    pub fn update_rotation(&self, rotate_max_bytes: u64, rotate_keep: usize) {
        self.rotate_max_bytes
            .store(rotate_max_bytes, Ordering::Relaxed);
        self.rotate_keep.store(rotate_keep, Ordering::Relaxed);
    }

    pub async fn write(
        &self,
        signing_key: &SigningKey,
        fingerprint: Option<&str>,
        method: &str,
        path: &str,
        ok: bool,
        message: &str,
    ) {
        let mut state = self.state.lock().await;
        if !state.initialized {
            drop(state);
            if let Err(e) = self
                .initialize_from_file(&signing_key.verifying_key(), 10)
                .await
            {
                tracing::warn!(error = %e, "audit tail verification failed during init");
            }
            state = self.state.lock().await;
        }

        let timestamp = OffsetDateTime::now_utc()
            .format(&time::format_description::well_known::Rfc3339)
            .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_string());

        let prev_hash = state.last_hash.clone();
        let unsigned = UnsignedAuditEntry {
            timestamp: &timestamp,
            fingerprint,
            method,
            path,
            ok,
            message,
            prev_hash: prev_hash.as_deref(),
        };
        let hash = compute_hash(&unsigned);
        let sig = signing_key.sign(hash.as_bytes());
        let signature = base64::engine::general_purpose::STANDARD.encode(sig.to_bytes());

        let entry = AuditEntry {
            timestamp,
            fingerprint: fingerprint.map(|s| s.to_string()),
            method: method.to_string(),
            path: path.to_string(),
            ok,
            message: message.to_string(),
            prev_hash,
            hash: Some(hash.clone()),
            signature: Some(signature),
        };
        let line = serde_json::to_string(&entry).unwrap_or_default() + "\n";

        if let Some(parent) = self.file.parent() {
            let _ = tokio::fs::create_dir_all(parent).await;
        }

        // Concurrency note: `write()` holds `self.state`'s mutex while we rotate/compress.
        // This ensures that even under high request concurrency we never spawn unbounded
        // gzip work in parallel.
        self.rotate_if_needed().await;

        let Ok(mut file) = tokio::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.file)
            .await
        else {
            return;
        };
        if file.write_all(line.as_bytes()).await.is_err() {
            return;
        }
        state.last_hash = Some(hash);
        self.entries_total.fetch_add(1, Ordering::Relaxed);
        metrics::counter!("clawmesh_audit_entries_total").increment(1);
    }

    pub fn entry_count(&self) -> u64 {
        self.entries_total.load(Ordering::Relaxed)
    }

    pub async fn flush(&self) -> Result<(), String> {
        // Serialize with `write()`/rotation to avoid syncing while a concurrent write is in-flight.
        let _state = self.state.lock().await;

        let file_res = tokio::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.file)
            .await;
        let file = match file_res {
            Ok(f) => f,
            Err(e) => return Err(e.to_string()),
        };
        file.sync_all().await.map_err(|e| e.to_string())
    }

    async fn rotate_if_needed(&self) {
        let rotate_keep = self.rotate_keep.load(Ordering::Relaxed);
        let rotate_max_bytes = self.rotate_max_bytes.load(Ordering::Relaxed);
        if rotate_keep == 0 || rotate_max_bytes == 0 {
            return;
        }

        let Ok(meta) = tokio::fs::metadata(&self.file).await else {
            return;
        };
        if meta.len() < rotate_max_bytes {
            return;
        }

        let Some(name) = self.file.file_name().and_then(|s| s.to_str()) else {
            return;
        };

        let oldest = self.archive_path(name, rotate_keep);
        let _ = tokio::fs::remove_file(oldest).await;
        for idx in (1..rotate_keep).rev() {
            let from = self.archive_path(name, idx);
            let to = self.archive_path(name, idx + 1);
            if tokio::fs::try_exists(&from).await.unwrap_or(false) {
                let _ = tokio::fs::rename(from, to).await;
            }
        }

        let rotating_src = self.file.with_file_name(format!("{name}.rotating"));
        if tokio::fs::rename(&self.file, &rotating_src).await.is_err() {
            return;
        }

        let archive = self.archive_path(name, 1);
        let archive_tmp = self.file.with_file_name(format!("{name}.1.gz.tmp"));
        if gzip_file(rotating_src.clone(), archive_tmp.clone())
            .await
            .is_ok()
        {
            let _ = tokio::fs::rename(&archive_tmp, &archive).await;
            let _ = tokio::fs::remove_file(&rotating_src).await;
        } else {
            let _ = tokio::fs::rename(&rotating_src, &self.file).await;
            let _ = tokio::fs::remove_file(&archive_tmp).await;
        }
    }

    fn archive_path(&self, file_name: &str, idx: usize) -> PathBuf {
        self.file.with_file_name(format!("{file_name}.{idx}.gz"))
    }

    pub async fn tail(&self, limit: usize) -> Vec<AuditEntry> {
        if limit == 0 {
            return Vec::new();
        }

        let Ok(mut file) = tokio::fs::File::open(&self.file).await else {
            return Vec::new();
        };
        let Ok(meta) = file.metadata().await else {
            return Vec::new();
        };

        const CHUNK_SIZE: usize = 64 * 1024;
        let mut pos = meta.len();
        let mut newline_count = 0usize;
        let mut chunks: Vec<Vec<u8>> = Vec::new();

        while pos > 0 && newline_count <= limit {
            let read_len = std::cmp::min(CHUNK_SIZE as u64, pos) as usize;
            pos -= read_len as u64;

            if file.seek(std::io::SeekFrom::Start(pos)).await.is_err() {
                break;
            }

            let mut buf = vec![0_u8; read_len];
            if file.read_exact(&mut buf).await.is_err() {
                break;
            }
            newline_count += buf.iter().filter(|&&b| b == b'\n').count();
            chunks.push(buf);
        }

        chunks.reverse();
        let total_len: usize = chunks.iter().map(|c| c.len()).sum();
        let mut raw = Vec::with_capacity(total_len);
        for chunk in chunks {
            raw.extend_from_slice(&chunk);
        }

        let raw = String::from_utf8_lossy(&raw);
        let mut out: Vec<AuditEntry> = Vec::with_capacity(std::cmp::min(limit, 128));
        for line in raw.lines().rev() {
            if out.len() >= limit {
                break;
            }
            if let Ok(entry) = serde_json::from_str::<AuditEntry>(line) {
                out.push(entry);
            }
        }
        out.reverse();
        out
    }

    /// Verifies the integrity of the last `limit` audit entries.
    ///
    /// Returns `Ok(Some(last_hash))` when a contiguous signed hash-chain suffix is valid.
    /// Returns `Ok(None)` when the file is missing/empty or only contains legacy unsigned entries.
    pub async fn verify_tail(
        &self,
        verifying_key: &VerifyingKey,
        limit: usize,
    ) -> Result<Option<String>, String> {
        let lines = self.tail_lines(limit).await?;
        if lines.is_empty() {
            return Ok(None);
        }

        let mut entries = Vec::with_capacity(lines.len());
        for (idx, line) in lines.iter().enumerate() {
            let e: AuditEntry = serde_json::from_str(line)
                .map_err(|e| format!("invalid audit entry JSON at tail index {idx}: {e}"))?;
            entries.push(e);
        }

        // Verify the contiguous signed suffix at the end of the file, to remain compatible with
        // legacy logs that pre-date hash-chaining and signatures.
        let mut start = entries.len();
        while start > 0 {
            let e = &entries[start - 1];
            if e.hash.as_deref().unwrap_or_default().is_empty()
                || e.signature.as_deref().unwrap_or_default().is_empty()
            {
                break;
            }
            start -= 1;
        }
        let signed = &entries[start..];
        if signed.is_empty() {
            return Ok(None);
        }

        let mut prev_expected_hash: Option<String> = None;
        for (idx, e) in signed.iter().enumerate() {
            if idx > 0 && e.prev_hash.as_deref() != prev_expected_hash.as_deref() {
                return Err(format!(
                    "audit prev_hash mismatch at signed index {idx}: expected {:?}, got {:?}",
                    prev_expected_hash, e.prev_hash
                ));
            }

            let expected_hash = compute_hash(&UnsignedAuditEntry {
                timestamp: &e.timestamp,
                fingerprint: e.fingerprint.as_deref(),
                method: &e.method,
                path: &e.path,
                ok: e.ok,
                message: &e.message,
                prev_hash: if idx == 0 {
                    e.prev_hash.as_deref()
                } else {
                    prev_expected_hash.as_deref()
                },
            });
            if e.hash.as_deref() != Some(expected_hash.as_str()) {
                return Err(format!(
                    "audit hash mismatch at signed index {idx}: expected {expected_hash}, got {:?}",
                    e.hash
                ));
            }

            let sig_b64 = e
                .signature
                .as_deref()
                .ok_or_else(|| format!("missing signature at signed index {idx}"))?;
            let sig_bytes = base64::engine::general_purpose::STANDARD
                .decode(sig_b64.as_bytes())
                .map_err(|e| format!("invalid signature base64 at signed index {idx}: {e}"))?;
            if sig_bytes.len() != 64 {
                return Err(format!(
                    "invalid signature length at signed index {idx}: expected 64 bytes, got {}",
                    sig_bytes.len()
                ));
            }
            let sig_arr: [u8; 64] = sig_bytes
                .as_slice()
                .try_into()
                .map_err(|_| "invalid signature bytes".to_string())?;
            let sig = Signature::from_bytes(&sig_arr);
            verifying_key
                .verify_strict(expected_hash.as_bytes(), &sig)
                .map_err(|_| format!("signature verify failed at signed index {idx}"))?;

            prev_expected_hash = Some(expected_hash);
        }

        Ok(prev_expected_hash)
    }

    /// Initializes the internal hash-chain state from disk and verifies the last `verify_tail`
    /// entries for tamper evidence.
    pub async fn initialize_from_file(
        &self,
        verifying_key: &VerifyingKey,
        verify_tail: usize,
    ) -> Result<(), String> {
        {
            let state = self.state.lock().await;
            if state.initialized {
                return Ok(());
            }
        }

        let existing_lines = count_lines_fast(&self.file).await.unwrap_or(0);
        self.entries_total
            .store(existing_lines as u64, Ordering::Relaxed);

        let verified = self.verify_tail(verifying_key, verify_tail).await;
        let mut state = self.state.lock().await;
        if state.initialized {
            return Ok(());
        }

        match verified {
            Ok(last_hash) => {
                state.last_hash = last_hash;
                state.initialized = true;
                Ok(())
            }
            Err(e) => {
                state.last_hash = None;
                state.initialized = true;
                Err(e)
            }
        }
    }

    async fn tail_lines(&self, limit: usize) -> Result<Vec<String>, String> {
        if limit == 0 {
            return Ok(Vec::new());
        }

        let file_res = tokio::fs::File::open(&self.file).await;
        let mut file = match file_res {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(e.to_string()),
        };
        let meta = file.metadata().await.map_err(|e| e.to_string())?;

        const CHUNK_SIZE: usize = 64 * 1024;
        let mut pos = meta.len();
        let mut newline_count = 0usize;
        let mut chunks: Vec<Vec<u8>> = Vec::new();

        while pos > 0 && newline_count <= limit {
            let read_len = std::cmp::min(CHUNK_SIZE as u64, pos) as usize;
            pos -= read_len as u64;

            file.seek(std::io::SeekFrom::Start(pos))
                .await
                .map_err(|e| e.to_string())?;

            let mut buf = vec![0_u8; read_len];
            file.read_exact(&mut buf).await.map_err(|e| e.to_string())?;
            newline_count += buf.iter().filter(|&&b| b == b'\n').count();
            chunks.push(buf);
        }

        chunks.reverse();
        let total_len: usize = chunks.iter().map(|c| c.len()).sum();
        let mut raw = Vec::with_capacity(total_len);
        for chunk in chunks {
            raw.extend_from_slice(&chunk);
        }

        let raw = String::from_utf8(raw).map_err(|_| "invalid utf-8 audit log file".to_string())?;
        let all: Vec<&str> = raw.lines().collect();
        let start = all.len().saturating_sub(limit);
        Ok(all[start..].iter().map(|s| s.to_string()).collect())
    }
}

async fn count_lines_fast(path: &std::path::Path) -> Result<usize, String> {
    let file_res = tokio::fs::File::open(path).await;
    let mut file = match file_res {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        Err(e) => return Err(e.to_string()),
    };

    let mut buf = [0u8; 64 * 1024];
    let mut count = 0usize;
    loop {
        let n = file.read(&mut buf).await.map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        count += buf[..n].iter().filter(|&&b| b == b'\n').count();
    }
    Ok(count)
}

#[derive(serde::Serialize)]
struct UnsignedAuditEntry<'a> {
    timestamp: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    fingerprint: Option<&'a str>,
    method: &'a str,
    path: &'a str,
    ok: bool,
    message: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    prev_hash: Option<&'a str>,
}

fn compute_hash(unsigned: &UnsignedAuditEntry<'_>) -> String {
    let raw = crate::canonical_json::canonical_json_bytes(unsigned);
    let mut hasher = Sha256::new();
    hasher.update(raw);
    format!("sha256:{}", hex::encode(hasher.finalize()))
}

async fn gzip_file(src: PathBuf, dest: PathBuf) -> Result<(), String> {
    tokio::task::spawn_blocking(move || -> Result<(), String> {
        use std::io::Write as _;

        let mut input = std::fs::File::open(&src).map_err(|e| e.to_string())?;
        let output = std::fs::File::create(&dest).map_err(|e| e.to_string())?;
        let mut gz = flate2::write::GzEncoder::new(output, flate2::Compression::default());
        std::io::copy(&mut input, &mut gz).map_err(|e| e.to_string())?;
        let mut out = gz.finish().map_err(|e| e.to_string())?;
        out.flush().map_err(|e| e.to_string())?;
        Ok(())
    })
    .await
    .map_err(|e| e.to_string())?
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand_core::OsRng;

    #[tokio::test]
    async fn tail_returns_last_n_entries() {
        let dir = std::env::temp_dir().join(format!("clawmesh-audit-{}", uuid::Uuid::new_v4()));
        tokio::fs::create_dir_all(&dir).await.unwrap();
        let file = dir.join("audit.jsonl");

        let log = AuditLog::new(file, u64::MAX, 0);
        let signing_key = SigningKey::generate(&mut OsRng);
        for i in 0..50 {
            log.write(
                &signing_key,
                Some("FP"),
                "GET",
                "/health",
                true,
                &format!("m{i}"),
            )
            .await;
        }

        let tail = log.tail(10).await;
        assert_eq!(tail.len(), 10);
        assert_eq!(tail[0].message, "m40");
        assert_eq!(tail[9].message, "m49");
    }

    #[tokio::test]
    async fn tail_limit_zero_is_empty() {
        let dir = std::env::temp_dir().join(format!("clawmesh-audit-{}", uuid::Uuid::new_v4()));
        tokio::fs::create_dir_all(&dir).await.unwrap();
        let file = dir.join("audit.jsonl");
        tokio::fs::write(&file, b"{\"timestamp\":\"t\"}\n")
            .await
            .unwrap();
        let log = AuditLog::new(file, u64::MAX, 0);
        assert!(log.tail(0).await.is_empty());
    }

    #[tokio::test]
    async fn tail_handles_missing_file() {
        let dir = std::env::temp_dir().join(format!("clawmesh-audit-{}", uuid::Uuid::new_v4()));
        tokio::fs::create_dir_all(&dir).await.unwrap();
        let log = AuditLog::new(dir.join("missing.jsonl"), u64::MAX, 0);
        assert!(log.tail(10).await.is_empty());
    }

    #[tokio::test]
    async fn audit_hash_chain_and_signatures_verify() {
        let dir = std::env::temp_dir().join(format!("clawmesh-audit-{}", uuid::Uuid::new_v4()));
        tokio::fs::create_dir_all(&dir).await.unwrap();
        let file = dir.join("audit.jsonl");

        let log = AuditLog::new(file, u64::MAX, 0);
        let signing_key = SigningKey::generate(&mut OsRng);
        let verifying_key = signing_key.verifying_key();

        log.write(&signing_key, None, "GET", "/health", true, "ok")
            .await;
        log.write(&signing_key, Some("FP"), "POST", "/job/plan", true, "plan")
            .await;

        let entries = log.tail(10).await;
        assert_eq!(entries.len(), 2);

        let mut prev_hash: Option<String> = None;
        for e in entries {
            assert_eq!(e.prev_hash, prev_hash);
            let expected_hash = compute_hash(&UnsignedAuditEntry {
                timestamp: &e.timestamp,
                fingerprint: e.fingerprint.as_deref(),
                method: &e.method,
                path: &e.path,
                ok: e.ok,
                message: &e.message,
                prev_hash: prev_hash.as_deref(),
            });
            assert_eq!(e.hash.as_deref(), Some(expected_hash.as_str()));

            let sig_b64 = e.signature.as_deref().expect("missing signature");
            let sig_bytes = base64::engine::general_purpose::STANDARD
                .decode(sig_b64.as_bytes())
                .unwrap();
            let sig_arr: [u8; 64] = sig_bytes.as_slice().try_into().unwrap();
            let sig = ed25519_dalek::Signature::from_bytes(&sig_arr);
            assert!(
                verifying_key
                    .verify_strict(expected_hash.as_bytes(), &sig)
                    .is_ok()
            );

            prev_hash = Some(expected_hash);
        }
    }

    #[tokio::test]
    async fn rotation_compresses_old_file() {
        let dir = std::env::temp_dir().join(format!("clawmesh-audit-{}", uuid::Uuid::new_v4()));
        tokio::fs::create_dir_all(&dir).await.unwrap();
        let file = dir.join("audit.jsonl");

        let log = AuditLog::new(file.clone(), 256, 3);
        let signing_key = SigningKey::generate(&mut OsRng);

        for _ in 0..10 {
            log.write(&signing_key, None, "GET", "/health", true, "ok")
                .await;
        }

        // Next write should trigger rotation (size threshold is tiny).
        log.write(&signing_key, None, "GET", "/health", true, "ok")
            .await;

        let rotated = dir.join("audit.jsonl.1.gz");
        assert!(tokio::fs::try_exists(&rotated).await.unwrap_or(false));
        assert!(tokio::fs::try_exists(&file).await.unwrap_or(false));
    }

    #[tokio::test]
    async fn verify_tail_accepts_valid_signed_suffix() {
        let dir = std::env::temp_dir().join(format!("clawmesh-audit-{}", uuid::Uuid::new_v4()));
        tokio::fs::create_dir_all(&dir).await.unwrap();
        let file = dir.join("audit.jsonl");

        let log = AuditLog::new(file, u64::MAX, 0);
        let signing_key = SigningKey::generate(&mut OsRng);
        let verifying_key = signing_key.verifying_key();

        log.write(&signing_key, None, "GET", "/health", true, "ok")
            .await;
        log.write(&signing_key, None, "GET", "/health", true, "ok2")
            .await;

        let last_hash = log.verify_tail(&verifying_key, 10).await.unwrap();
        assert!(last_hash.is_some());
    }

    #[tokio::test]
    async fn verify_tail_rejects_tampering() {
        let dir = std::env::temp_dir().join(format!("clawmesh-audit-{}", uuid::Uuid::new_v4()));
        tokio::fs::create_dir_all(&dir).await.unwrap();
        let file = dir.join("audit.jsonl");

        let log = AuditLog::new(file.clone(), u64::MAX, 0);
        let signing_key = SigningKey::generate(&mut OsRng);
        let verifying_key = signing_key.verifying_key();

        log.write(&signing_key, None, "GET", "/health", true, "ok")
            .await;
        log.write(
            &signing_key,
            None,
            "POST",
            "/job/plan",
            true,
            "unique-message",
        )
        .await;

        let raw = tokio::fs::read_to_string(&file).await.unwrap();
        let tampered = raw.replace("unique-message", "tampered-message");
        tokio::fs::write(&file, tampered).await.unwrap();

        assert!(log.verify_tail(&verifying_key, 10).await.is_err());
    }
}
