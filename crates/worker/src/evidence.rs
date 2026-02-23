// SPDX-License-Identifier: MIT

use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::atomic::AtomicUsize;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::SystemTime;

use base64::Engine as _;
pub use clawmesh_types::EvidenceRecord;
use clawmesh_types::{Action, ActionOutcome};
use ed25519_dalek::{Signer as _, SigningKey};
use sha2::{Digest, Sha256};
use time::OffsetDateTime;
use uuid::Uuid;

#[derive(Debug)]
pub struct EvidenceStore {
    evidence_dir: PathBuf,
    compress_after_bytes: usize,
    retention_days: AtomicU64,
    max_records_per_job: AtomicUsize,
}

impl EvidenceStore {
    pub fn new(evidence_dir: PathBuf, compress_after_bytes: usize) -> Self {
        Self {
            evidence_dir,
            compress_after_bytes,
            retention_days: AtomicU64::new(u64::MAX),
            max_records_per_job: AtomicUsize::new(200),
        }
    }

    pub fn set_retention_days(&self, retention_days: Option<u64>) {
        let v = retention_days.unwrap_or(u64::MAX);
        self.retention_days.store(v, Ordering::Relaxed);
    }

    pub fn set_max_records_per_job(&self, max: usize) {
        self.max_records_per_job
            .store(std::cmp::max(1, max), Ordering::Relaxed);
    }

    pub fn spawn_maintenance(store: std::sync::Arc<Self>, interval: std::time::Duration) {
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(interval);
            loop {
                ticker.tick().await;
                let retention_days = store.retention_days.load(Ordering::Relaxed);
                if retention_days != u64::MAX
                    && let Err(e) = store.cleanup_expired(retention_days).await
                {
                    tracing::warn!(error = %e, retention_days, "evidence cleanup failed");
                }
                if let Err(e) = store.compress_large_plain_files().await {
                    tracing::warn!(error = %e, "evidence compression scan failed");
                }
            }
        });
    }

    pub fn spawn_cleanup(
        store: std::sync::Arc<Self>,
        retention_days: u64,
        interval: std::time::Duration,
    ) {
        store.set_retention_days(Some(retention_days));
        Self::spawn_maintenance(store, interval)
    }

    pub async fn write_screenshot_png(
        &self,
        job_id: &str,
        seq: u32,
        png_bytes: &[u8],
    ) -> Result<String, String> {
        self.write_screenshot(job_id, seq, "png", png_bytes).await
    }

    pub async fn write_job_evidence(
        &self,
        job_id: &str,
        outcomes: &[ActionOutcome],
        signing_key: &SigningKey,
    ) -> Result<String, String> {
        let max_records = self.max_records_per_job.load(Ordering::Relaxed);
        if outcomes.len() > max_records {
            return Err(format!(
                "too many evidence records for a single job (got {}, max {})",
                outcomes.len(),
                max_records
            ));
        }
        ensure_valid_job_id(job_id)?;
        let mut records: Vec<EvidenceRecord> = Vec::with_capacity(outcomes.len());
        let mut prev_hash: Option<String> = None;

        for (idx, outcome) in outcomes.iter().enumerate() {
            let timestamp = OffsetDateTime::now_utc()
                .format(&time::format_description::well_known::Rfc3339)
                .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_string());

            let unsigned = UnsignedEvidence {
                job_id,
                seq: idx as u32,
                action: &outcome.action,
                ok: outcome.ok,
                summary: &outcome.summary,
                timestamp: &timestamp,
                prev_hash: prev_hash.as_deref(),
            };

            let hash = compute_hash(&unsigned);
            let sig = signing_key.sign(hash.as_bytes());
            let signature = base64::engine::general_purpose::STANDARD.encode(sig.to_bytes());
            let record = EvidenceRecord {
                job_id: job_id.to_string(),
                seq: idx as u32,
                action: outcome.action.clone(),
                ok: outcome.ok,
                summary: outcome.summary.clone(),
                timestamp,
                prev_hash: prev_hash.clone(),
                hash: hash.clone(),
                signature: Some(signature),
            };
            prev_hash = Some(hash);
            records.push(record);
        }

        let head = prev_hash.unwrap_or_else(|| "sha256:".to_string());
        self.write_records(job_id, &records)
            .await
            .map_err(|e| e.to_string())?;
        Ok(head)
    }

    pub async fn read_job_evidence(&self, job_id: &str) -> Result<Vec<EvidenceRecord>, String> {
        let raw = self.read_evidence_raw(job_id).await?;
        let mut out = Vec::new();
        for line in raw.lines() {
            let record: EvidenceRecord = serde_json::from_str(line).map_err(|e| e.to_string())?;
            out.push(record);
        }
        Ok(out)
    }

    pub async fn read_screenshot(&self, job_id: &str, seq: u32) -> Result<Vec<u8>, String> {
        let path = self.screenshot_path(job_id, seq, "png")?;
        if !tokio::fs::try_exists(&path)
            .await
            .map_err(|e| e.to_string())?
        {
            return Err("screenshot not found".to_string());
        }
        tokio::fs::read(&path).await.map_err(|e| e.to_string())
    }

    fn evidence_path(&self, job_id: &str) -> Result<PathBuf, String> {
        ensure_valid_job_id(job_id)?;
        Ok(self.evidence_dir.join(format!("{job_id}.jsonl")))
    }

    fn evidence_path_gz(&self, job_id: &str) -> Result<PathBuf, String> {
        ensure_valid_job_id(job_id)?;
        Ok(self.evidence_dir.join(format!("{job_id}.jsonl.gz")))
    }

    fn screenshot_dir(&self) -> PathBuf {
        self.evidence_dir.join("screenshots")
    }

    fn screenshot_path(&self, job_id: &str, seq: u32, ext: &str) -> Result<PathBuf, String> {
        ensure_valid_job_id(job_id)?;
        if ext != "png" {
            return Err("unsupported screenshot file type".to_string());
        }
        Ok(self.screenshot_dir().join(format!("{job_id}_{seq}.{ext}")))
    }

    async fn write_screenshot(
        &self,
        job_id: &str,
        seq: u32,
        ext: &str,
        bytes: &[u8],
    ) -> Result<String, String> {
        let path = self.screenshot_path(job_id, seq, ext)?;
        let tmp = path.with_extension("tmp");

        tokio::fs::create_dir_all(self.screenshot_dir())
            .await
            .map_err(|e| e.to_string())?;

        tokio::fs::write(&tmp, bytes)
            .await
            .map_err(|e| e.to_string())?;
        tokio::fs::rename(&tmp, &path)
            .await
            .map_err(|e| e.to_string())?;

        let mut hasher = Sha256::new();
        hasher.update(bytes);
        Ok(format!("sha256:{}", hex::encode(hasher.finalize())))
    }

    async fn write_records(
        &self,
        job_id: &str,
        records: &[EvidenceRecord],
    ) -> Result<(), std::io::Error> {
        let path = self.evidence_path(job_id).map_err(std::io::Error::other)?;
        let gz_path = self
            .evidence_path_gz(job_id)
            .map_err(std::io::Error::other)?;
        let tmp = path.with_extension("tmp");
        let gz_tmp = gz_path.with_extension("tmp");

        let mut buf = String::new();
        for r in records {
            buf.push_str(&serde_json::to_string(r).unwrap_or_default());
            buf.push('\n');
        }

        if buf.len() > self.compress_after_bytes {
            let compressed = gzip_bytes(buf.as_bytes()).map_err(std::io::Error::other)?;
            tokio::fs::write(&gz_tmp, compressed).await?;
            tokio::fs::rename(&gz_tmp, &gz_path).await?;
            let _ = tokio::fs::remove_file(&path).await;
        } else {
            tokio::fs::write(&tmp, buf).await?;
            tokio::fs::rename(&tmp, &path).await?;
            let _ = tokio::fs::remove_file(&gz_path).await;
        }
        Ok(())
    }

    async fn read_evidence_raw(&self, job_id: &str) -> Result<String, String> {
        let path = self.evidence_path(job_id)?;
        let gz_path = self.evidence_path_gz(job_id)?;

        let exists_plain = tokio::fs::try_exists(&path)
            .await
            .map_err(|e| e.to_string())?;
        let exists_gz = tokio::fs::try_exists(&gz_path)
            .await
            .map_err(|e| e.to_string())?;

        if !exists_plain && !exists_gz {
            return Err("unknown job_id".to_string());
        }

        if exists_plain {
            return tokio::fs::read_to_string(&path)
                .await
                .map_err(|e| e.to_string());
        }

        let bytes = tokio::fs::read(&gz_path).await.map_err(|e| e.to_string())?;
        let out = gunzip_bytes(&bytes).map_err(|e| e.to_string())?;
        String::from_utf8(out).map_err(|_| "invalid utf-8 evidence file".to_string())
    }

    async fn cleanup_expired(&self, retention_days: u64) -> Result<(), String> {
        let cutoff = retention_cutoff(retention_days);

        let mut expired_job_ids: HashSet<String> = HashSet::new();

        let mut dir = match tokio::fs::read_dir(&self.evidence_dir).await {
            Ok(dir) => dir,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e.to_string()),
        };

        while let Ok(Some(ent)) = dir.next_entry().await {
            let path = ent.path();
            if path.is_dir() {
                continue;
            }
            let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
                continue;
            };
            if name == "screenshots" {
                continue;
            }

            let job_id = if let Some(job_id) = name.strip_suffix(".jsonl.gz") {
                job_id
            } else if let Some(job_id) = name.strip_suffix(".jsonl") {
                job_id
            } else {
                continue;
            };
            if ensure_valid_job_id(job_id).is_err() {
                continue;
            }

            let Ok(meta) = ent.metadata().await else {
                continue;
            };
            let Ok(modified) = meta.modified() else {
                continue;
            };
            if is_older_than_cutoff(modified, cutoff) && tokio::fs::remove_file(&path).await.is_ok()
            {
                expired_job_ids.insert(job_id.to_string());
            }
        }

        // Best-effort cleanup for screenshots.
        let screenshot_dir = self.screenshot_dir();
        let mut dir = match tokio::fs::read_dir(&screenshot_dir).await {
            Ok(dir) => dir,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e.to_string()),
        };

        while let Ok(Some(ent)) = dir.next_entry().await {
            let path = ent.path();
            if path.is_dir() {
                continue;
            }
            let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
                continue;
            };
            let Some(stem) = name.strip_suffix(".png") else {
                continue;
            };
            let Some((job_id, _seq)) = stem.rsplit_once('_') else {
                continue;
            };
            if ensure_valid_job_id(job_id).is_err() {
                continue;
            }

            let Ok(meta) = ent.metadata().await else {
                continue;
            };
            let Ok(modified) = meta.modified() else {
                continue;
            };

            let expired =
                expired_job_ids.contains(job_id) || is_older_than_cutoff(modified, cutoff);
            if expired {
                let _ = tokio::fs::remove_file(path).await;
            }
        }

        Ok(())
    }

    async fn compress_large_plain_files(&self) -> Result<(), String> {
        let mut dir = match tokio::fs::read_dir(&self.evidence_dir).await {
            Ok(dir) => dir,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e.to_string()),
        };

        while let Ok(Some(ent)) = dir.next_entry().await {
            let path = ent.path();
            if path.is_dir() {
                continue;
            }
            let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
                continue;
            };
            if !name.ends_with(".jsonl") {
                continue;
            }
            if name.ends_with(".tmp") || name.ends_with(".jsonl.tmp") {
                continue;
            }

            let Ok(meta) = ent.metadata().await else {
                continue;
            };
            if meta.len() <= self.compress_after_bytes as u64 {
                continue;
            }

            let Some(job_id) = name.strip_suffix(".jsonl") else {
                continue;
            };
            if ensure_valid_job_id(job_id).is_err() {
                continue;
            }

            let gz_path = self.evidence_path_gz(job_id)?;
            if tokio::fs::try_exists(&gz_path)
                .await
                .map_err(|e| e.to_string())?
            {
                continue;
            }

            let gz_tmp = gz_path.with_extension("tmp");
            if gzip_file(path.clone(), gz_tmp.clone()).await.is_ok() {
                let _ = tokio::fs::rename(&gz_tmp, &gz_path).await;
                let _ = tokio::fs::remove_file(&path).await;
            } else {
                let _ = tokio::fs::remove_file(&gz_tmp).await;
            }
        }

        Ok(())
    }
}

#[derive(serde::Serialize)]
struct UnsignedEvidence<'a> {
    job_id: &'a str,
    seq: u32,
    action: &'a Action,
    ok: bool,
    summary: &'a str,
    timestamp: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    prev_hash: Option<&'a str>,
}

fn compute_hash(unsigned: &UnsignedEvidence<'_>) -> String {
    let raw = crate::canonical_json::canonical_json_bytes(unsigned);
    let mut hasher = Sha256::new();
    hasher.update(raw);
    format!("sha256:{}", hex::encode(hasher.finalize()))
}

fn gzip_bytes(input: &[u8]) -> Result<Vec<u8>, String> {
    use std::io::Write as _;

    let mut out = Vec::new();
    let mut gz = flate2::write::GzEncoder::new(&mut out, flate2::Compression::default());
    gz.write_all(input).map_err(|e| e.to_string())?;
    gz.finish().map_err(|e| e.to_string())?;
    Ok(out)
}

async fn gzip_file(src: PathBuf, dst: PathBuf) -> Result<(), String> {
    tokio::task::spawn_blocking(move || -> Result<(), String> {
        use std::io::{Read as _, Write as _};

        let mut input =
            std::io::BufReader::new(std::fs::File::open(&src).map_err(|e| e.to_string())?);
        let output = std::fs::File::create(&dst).map_err(|e| e.to_string())?;
        let mut enc = flate2::write::GzEncoder::new(output, flate2::Compression::default());

        let mut buf = [0_u8; 1024 * 128];
        loop {
            let n = input.read(&mut buf).map_err(|e| e.to_string())?;
            if n == 0 {
                break;
            }
            enc.write_all(&buf[..n]).map_err(|e| e.to_string())?;
        }
        enc.finish().map_err(|e| e.to_string())?;
        Ok(())
    })
    .await
    .map_err(|e| e.to_string())?
}

fn gunzip_bytes(input: &[u8]) -> Result<Vec<u8>, String> {
    use std::io::Read as _;

    let mut gz = flate2::read::GzDecoder::new(input);
    let mut out = Vec::new();
    gz.read_to_end(&mut out).map_err(|e| e.to_string())?;
    Ok(out)
}

fn ensure_valid_job_id(job_id: &str) -> Result<(), String> {
    let rest = job_id
        .strip_prefix("job_")
        .ok_or_else(|| "invalid job_id".to_string())?;
    Uuid::parse_str(rest).map_err(|_| "invalid job_id".to_string())?;
    Ok(())
}

fn retention_cutoff(retention_days: u64) -> OffsetDateTime {
    let now = OffsetDateTime::now_utc();
    let today = now.date();
    let midnight = OffsetDateTime::new_utc(today, time::Time::MIDNIGHT);
    midnight - time::Duration::days(retention_days as i64)
}

fn is_older_than_cutoff(modified: SystemTime, cutoff: OffsetDateTime) -> bool {
    let Ok(dur) = modified.duration_since(SystemTime::UNIX_EPOCH) else {
        return false;
    };
    let Ok(ts) = OffsetDateTime::from_unix_timestamp(dur.as_secs() as i64) else {
        return false;
    };
    ts < cutoff
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand_core::OsRng;

    #[test]
    fn evidence_hash_changes_if_content_changes() {
        let u1 = UnsignedEvidence {
            job_id: "j",
            seq: 0,
            action: &Action::Snapshot,
            ok: true,
            summary: "ok",
            timestamp: "t",
            prev_hash: None,
        };
        let u2 = UnsignedEvidence {
            summary: "tamper",
            ..u1
        };
        assert_ne!(compute_hash(&u1), compute_hash(&u2));
    }

    #[tokio::test]
    async fn evidence_chain_is_consistent_for_written_job() {
        let dir = std::env::temp_dir().join(format!("clawmesh-evidence-{}", Uuid::new_v4()));
        tokio::fs::create_dir_all(&dir).await.unwrap();

        let store = EvidenceStore::new(dir, 1024 * 1024);
        let job_id = format!("job_{}", Uuid::new_v4());
        let outcomes = vec![
            ActionOutcome {
                action: Action::Snapshot,
                ok: true,
                summary: "snapshot".to_string(),
            },
            ActionOutcome {
                action: Action::GetTitle,
                ok: true,
                summary: "title".to_string(),
            },
        ];

        let signing_key = SigningKey::generate(&mut OsRng);
        let verifying_key = signing_key.verifying_key();
        store
            .write_job_evidence(&job_id, &outcomes, &signing_key)
            .await
            .unwrap();
        let records = store.read_job_evidence(&job_id).await.unwrap();
        assert_eq!(records.len(), outcomes.len());

        let mut prev: Option<String> = None;
        for r in &records {
            assert_eq!(r.prev_hash, prev);

            let unsigned = UnsignedEvidence {
                job_id: &r.job_id,
                seq: r.seq,
                action: &r.action,
                ok: r.ok,
                summary: &r.summary,
                timestamp: &r.timestamp,
                prev_hash: prev.as_deref(),
            };
            assert_eq!(r.hash, compute_hash(&unsigned));

            let sig_b64 = r.signature.as_deref().expect("missing signature");
            let sig_bytes = base64::engine::general_purpose::STANDARD
                .decode(sig_b64.as_bytes())
                .unwrap();
            let sig_arr: [u8; 64] = sig_bytes.as_slice().try_into().unwrap();
            let sig = ed25519_dalek::Signature::from_bytes(&sig_arr);
            assert!(verifying_key.verify_strict(r.hash.as_bytes(), &sig).is_ok());

            prev = Some(r.hash.clone());
        }
    }

    #[tokio::test]
    async fn evidence_rejects_invalid_job_id() {
        let dir = std::env::temp_dir().join(format!("clawmesh-evidence-{}", Uuid::new_v4()));
        tokio::fs::create_dir_all(&dir).await.unwrap();
        let store = EvidenceStore::new(dir, 1024 * 1024);

        let outcomes = vec![ActionOutcome {
            action: Action::Snapshot,
            ok: true,
            summary: "ok".to_string(),
        }];

        let signing_key = SigningKey::generate(&mut OsRng);
        let err = store
            .write_job_evidence("not-a-job-id", &outcomes, &signing_key)
            .await
            .unwrap_err();
        assert!(err.contains("invalid job_id"));
    }
}
