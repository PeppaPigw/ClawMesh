// SPDX-License-Identifier: MIT

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::SystemTime;

use base64::Engine as _;
use dashmap::DashMap;
use ed25519_dalek::Signature;
use ed25519_dalek::VerifyingKey;
use serde::{Deserialize, Serialize};
use sha2::Digest as _;
use time::OffsetDateTime;

use crate::crypto::{DeviceIdentity, fingerprint_for_key};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerEntry {
    pub name: String,
    pub public_key: String,
    pub added_at: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub groups: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_seen_url: Option<String>,
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
struct PeersFile {
    peers: BTreeMap<String, PeerEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PeersSigFile {
    version: u32,
    signature_b64: String,
}

const PEERS_SIG_VERSION: u32 = 1;

#[derive(Debug)]
pub struct PeersStore {
    peers_file: Arc<std::path::PathBuf>,
    peers_sig_file: Arc<std::path::PathBuf>,
    identity: Arc<DeviceIdentity>,
    peers: tokio::sync::RwLock<BTreeMap<String, PeerEntry>>,
    last_state: tokio::sync::Mutex<Option<FileState>>,
}

#[derive(Debug, Clone)]
pub struct PendingPair {
    pub name: String,
    pub verifying_key: VerifyingKey,
    pub expires_at: OffsetDateTime,
}

#[derive(Debug)]
pub struct PendingPairs {
    pending: DashMap<String, PendingPair>,
    max_entries: usize,
}

#[derive(Debug, PartialEq, Eq)]
pub enum PendingPairInsertError {
    CapacityFull,
}

impl PeersStore {
    pub async fn load(
        peers_file: std::path::PathBuf,
        identity: Arc<DeviceIdentity>,
    ) -> Result<Self, String> {
        let peers_sig_file = peers_sig_path(&peers_file);
        let initial =
            load_peers_file(&peers_file, &peers_sig_file, &identity.verifying_key).await?;
        let last_state = file_state(&peers_file).await;
        Ok(Self {
            peers_file: Arc::new(peers_file),
            peers_sig_file: Arc::new(peers_sig_file),
            identity,
            peers: tokio::sync::RwLock::new(initial.peers),
            last_state: tokio::sync::Mutex::new(last_state),
        })
    }

    pub async fn get_verifying_key(&self, fingerprint: &str) -> Option<VerifyingKey> {
        let _ = self.refresh_if_changed().await;
        if let Some(entry) = self.peers.read().await.get(fingerprint) {
            let bytes = hex::decode(&entry.public_key).ok()?;
            let key = VerifyingKey::from_bytes(bytes.as_slice().try_into().ok()?).ok()?;
            if fingerprint_for_key(&key) != fingerprint {
                return None;
            }
            return Some(key);
        }
        None
    }

    pub async fn upsert_peer(&self, fingerprint: String, entry: PeerEntry) -> Result<(), String> {
        {
            let mut guard = self.peers.write().await;
            guard.insert(fingerprint, entry);
        }
        self.persist().await
    }

    pub async fn rotate_peer_key(
        &self,
        old_fingerprint: &str,
        new_fingerprint: String,
        new_public_key: String,
    ) -> Result<(), String> {
        let _ = self.refresh_if_changed().await;
        {
            let mut guard = self.peers.write().await;
            let Some(mut entry) = guard.remove(old_fingerprint) else {
                return Err("unknown fingerprint".to_string());
            };
            if guard.contains_key(&new_fingerprint) {
                return Err("new fingerprint already exists in peers".to_string());
            }
            entry.public_key = new_public_key;
            guard.insert(new_fingerprint, entry);
        }
        self.persist().await
    }

    pub async fn remove_peer(&self, fingerprint: &str) -> Result<bool, String> {
        let removed = {
            let mut guard = self.peers.write().await;
            guard.remove(fingerprint).is_some()
        };
        if !removed {
            return Ok(false);
        }
        self.persist().await?;
        Ok(true)
    }

    pub async fn list(&self) -> Vec<(String, PeerEntry)> {
        let _ = self.refresh_if_changed().await;
        self.peers
            .read()
            .await
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect()
    }

    pub async fn validate_on_disk(&self) -> Result<(), String> {
        let _ = load_peers_file(
            &self.peers_file,
            &self.peers_sig_file,
            &self.identity.verifying_key,
        )
        .await?;
        Ok(())
    }

    pub async fn get_entry(&self, fingerprint: &str) -> Option<PeerEntry> {
        let _ = self.refresh_if_changed().await;
        self.peers.read().await.get(fingerprint).cloned()
    }

    async fn refresh_if_changed(&self) -> Result<(), String> {
        let current = file_state(&self.peers_file).await;
        let mut guard = self.last_state.lock().await;

        if current == *guard {
            return Ok(());
        }

        let file = match load_peers_file(
            &self.peers_file,
            &self.peers_sig_file,
            &self.identity.verifying_key,
        )
        .await
        {
            Ok(f) => f,
            Err(e) => {
                tracing::warn!(error = %e, "failed to reload peers.yml; keeping existing in-memory peers");
                return Err(e);
            }
        };
        {
            let mut peers = self.peers.write().await;
            *peers = file.peers;
        }
        *guard = current;
        Ok(())
    }

    async fn persist(&self) -> Result<(), String> {
        let snapshot = {
            let guard = self.peers.read().await;
            PeersFile {
                peers: guard.clone(),
            }
        };
        let raw = serde_yaml::to_string(&snapshot).map_err(|e| e.to_string())?;

        // Remove the old signature file first so crashes during persist leave a missing
        // signature (warn + continue) rather than a mismatched signature (hard error).
        let _ = tokio::fs::remove_file(&*self.peers_sig_file).await;

        let sig = self.identity.sign(raw.as_bytes());
        let sig_b64 = base64::engine::general_purpose::STANDARD.encode(sig.to_bytes());
        let sig_file = PeersSigFile {
            version: PEERS_SIG_VERSION,
            signature_b64: sig_b64,
        };
        let sig_raw = serde_json::to_string_pretty(&sig_file).unwrap_or_default();

        atomic_write(&self.peers_file, raw)
            .await
            .map_err(|e| e.to_string())?;
        ensure_private_file_permissions(&self.peers_file).await?;

        atomic_write(&self.peers_sig_file, sig_raw)
            .await
            .map_err(|e| e.to_string())?;
        ensure_private_file_permissions(&self.peers_sig_file).await?;

        let current = file_state(&self.peers_file).await;
        let mut guard = self.last_state.lock().await;
        *guard = current;
        Ok(())
    }
}

impl PendingPairs {
    pub fn new(max_entries: usize) -> Self {
        Self {
            pending: DashMap::new(),
            max_entries: max_entries.max(1),
        }
    }

    pub fn len(&self) -> usize {
        self.prune();
        self.pending.len()
    }

    fn prune(&self) {
        let now = OffsetDateTime::now_utc();
        self.pending.retain(|_, v| v.expires_at > now);
    }

    pub fn try_insert(
        &self,
        fingerprint: String,
        pending_pair: PendingPair,
    ) -> Result<(), PendingPairInsertError> {
        self.prune();
        if self.pending.len() >= self.max_entries {
            return Err(PendingPairInsertError::CapacityFull);
        }
        self.pending.insert(fingerprint, pending_pair);
        Ok(())
    }

    pub fn take_if_valid(&self, fingerprint: &str) -> Option<PendingPair> {
        self.prune();
        self.pending.remove(fingerprint).map(|(_, v)| v)
    }

    pub fn peek_key(&self, fingerprint: &str) -> Option<VerifyingKey> {
        self.prune();
        self.pending.get(fingerprint).map(|r| r.verifying_key)
    }
}

pub fn fingerprint_for_public_key_hex(pubkey_hex: &str) -> Result<(String, VerifyingKey), String> {
    let bytes = hex::decode(pubkey_hex).map_err(|e| e.to_string())?;
    let key = VerifyingKey::from_bytes(bytes.as_slice().try_into().map_err(|_| "bad key")?)
        .map_err(|e| e.to_string())?;
    let fp = fingerprint_for_key(&key);
    Ok((fp, key))
}

fn peers_sig_path(peers_file: &Path) -> PathBuf {
    let file_name = peers_file
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("peers.yml");
    peers_file.with_file_name(format!("{file_name}.sig"))
}

async fn load_peers_file(
    peers_path: &Path,
    sig_path: &Path,
    verifying_key: &VerifyingKey,
) -> Result<PeersFile, String> {
    if !tokio::fs::try_exists(peers_path)
        .await
        .map_err(|e| e.to_string())?
    {
        return Ok(PeersFile::default());
    }

    ensure_private_file_permissions(peers_path).await?;
    let peers_bytes = tokio::fs::read(peers_path)
        .await
        .map_err(|e| e.to_string())?;

    if tokio::fs::try_exists(sig_path)
        .await
        .map_err(|e| e.to_string())?
    {
        ensure_private_file_permissions(sig_path).await?;
        let sig_raw = tokio::fs::read_to_string(sig_path)
            .await
            .map_err(|e| e.to_string())?;
        let sig_file: PeersSigFile = serde_json::from_str(&sig_raw).map_err(|e| e.to_string())?;
        if sig_file.version != PEERS_SIG_VERSION {
            return Err(format!(
                "unsupported peers signature version: {}",
                sig_file.version
            ));
        }

        let sig_bytes = base64::engine::general_purpose::STANDARD
            .decode(sig_file.signature_b64.as_bytes())
            .map_err(|e| e.to_string())?;
        let sig_arr: [u8; 64] = sig_bytes
            .as_slice()
            .try_into()
            .map_err(|_| "invalid peers signature length".to_string())?;
        let sig = Signature::from_bytes(&sig_arr);
        verifying_key
            .verify_strict(&peers_bytes, &sig)
            .map_err(|_| "peers.yml signature verification failed".to_string())?;
    } else {
        tracing::warn!(
            peers = %peers_path.display(),
            sig = %sig_path.display(),
            "peers.yml signature file missing; peers.yml is not integrity-protected"
        );
    }

    let raw = std::str::from_utf8(&peers_bytes).map_err(|_| "peers.yml is not valid UTF-8")?;
    serde_yaml::from_str(raw).map_err(|e| e.to_string())
}

#[cfg(unix)]
async fn ensure_private_file_permissions(path: &Path) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;

    let meta = tokio::fs::metadata(path).await.map_err(|e| e.to_string())?;
    let mode = meta.permissions().mode() & 0o777;
    if mode == 0o600 {
        return Ok(());
    }

    tracing::warn!(
        path = %path.display(),
        mode = format!("{mode:#o}"),
        "peer store file permissions are not private; hardening to 0600"
    );

    let perms = std::fs::Permissions::from_mode(0o600);
    tokio::fs::set_permissions(path, perms)
        .await
        .map_err(|e| e.to_string())?;
    Ok(())
}

#[cfg(not(unix))]
async fn ensure_private_file_permissions(_path: &Path) -> Result<(), String> {
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FileState {
    modified: SystemTime,
    len: u64,
    sha256: [u8; 32],
}

async fn file_state(path: &Path) -> Option<FileState> {
    let meta = tokio::fs::metadata(path).await.ok()?;
    let modified = meta.modified().ok()?;
    let raw = tokio::fs::read(path).await.ok()?;
    let mut hasher = sha2::Sha256::new();
    hasher.update(&raw);
    let sha256: [u8; 32] = hasher.finalize().into();
    Some(FileState {
        modified,
        len: meta.len(),
        sha256,
    })
}

async fn atomic_write(path: &Path, content: String) -> Result<(), std::io::Error> {
    let path = path.to_path_buf();
    tokio::task::spawn_blocking(move || -> Result<(), std::io::Error> {
        use std::io::Write as _;

        let parent = path
            .parent()
            .ok_or_else(|| std::io::Error::other("missing parent directory"))?;
        std::fs::create_dir_all(parent)?;

        let mut tmp = tempfile::NamedTempFile::new_in(parent)?;
        tmp.write_all(content.as_bytes())?;
        tmp.flush()?;
        tmp.as_file().sync_all()?;

        match tmp.persist(&path) {
            Ok(_) => Ok(()),
            Err(err) => Err(err.error),
        }
    })
    .await
    .map_err(|e| std::io::Error::other(e.to_string()))?
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;
    use rand_core::OsRng;
    use time::Duration as TimeDuration;

    fn random_pending_pair(name: &str, offset_secs: i64) -> (String, PendingPair) {
        let verifying_key = SigningKey::generate(&mut OsRng).verifying_key();
        (
            format!("fp-{name}-{offset_secs}"),
            PendingPair {
                name: name.to_string(),
                verifying_key,
                expires_at: OffsetDateTime::now_utc() + TimeDuration::seconds(offset_secs),
            },
        )
    }

    #[test]
    fn capacity_blocks_new_requests() {
        let pool = PendingPairs::new(1);
        let (fp, pending) = random_pending_pair("one", 60);
        assert!(pool.try_insert(fp, pending).is_ok());
        let (fp2, pending2) = random_pending_pair("two", 60);
        assert_eq!(
            pool.try_insert(fp2, pending2),
            Err(PendingPairInsertError::CapacityFull)
        );
    }

    #[test]
    fn expired_entries_free_slots() {
        let pool = PendingPairs::new(1);
        let (fp_old, pending_old) = random_pending_pair("old", -60);
        assert!(pool.try_insert(fp_old, pending_old).is_ok());
        let (fp_new, pending_new) = random_pending_pair("new", 60);
        assert!(pool.try_insert(fp_new, pending_new).is_ok());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn peers_file_permissions_are_hardened() {
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!("clawmesh-peers-{}", uuid::Uuid::new_v4()));
        tokio::fs::create_dir_all(&dir).await.unwrap();
        let peers_file = dir.join("peers.yml");
        tokio::fs::write(&peers_file, "peers: {}\n").await.unwrap();

        // Simulate an insecure file created by external tooling.
        let perms = std::fs::Permissions::from_mode(0o644);
        tokio::fs::set_permissions(&peers_file, perms)
            .await
            .unwrap();

        let signing_key = SigningKey::generate(&mut OsRng);
        let verifying_key = signing_key.verifying_key();
        let identity = Arc::new(DeviceIdentity {
            signing_key,
            verifying_key,
            fingerprint: fingerprint_for_key(&verifying_key),
        });

        let store = PeersStore::load(peers_file.clone(), identity)
            .await
            .unwrap();
        let mode = tokio::fs::metadata(&peers_file)
            .await
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);

        // Persist should preserve hardened perms.
        store
            .upsert_peer(
                "FP".to_string(),
                PeerEntry {
                    name: "n".to_string(),
                    public_key: "00".to_string(),
                    added_at: "t".to_string(),
                    groups: Vec::new(),
                    url: None,
                    last_seen_url: None,
                },
            )
            .await
            .unwrap();
        let mode = tokio::fs::metadata(&peers_file)
            .await
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }

    #[tokio::test]
    async fn peers_file_signature_detects_tamper_and_allows_missing_sig() {
        let dir = tempfile::tempdir().unwrap();
        let peers_file = dir.path().join("peers.yml");

        let signing_key = SigningKey::generate(&mut OsRng);
        let verifying_key = signing_key.verifying_key();
        let identity = Arc::new(DeviceIdentity {
            signing_key,
            verifying_key,
            fingerprint: fingerprint_for_key(&verifying_key),
        });

        let store = PeersStore::load(peers_file.clone(), Arc::clone(&identity))
            .await
            .unwrap();
        store
            .upsert_peer(
                "FP".to_string(),
                PeerEntry {
                    name: "n".to_string(),
                    public_key: "00".to_string(),
                    added_at: "t".to_string(),
                    groups: Vec::new(),
                    url: None,
                    last_seen_url: None,
                },
            )
            .await
            .unwrap();

        let sig_file = peers_sig_path(&peers_file);
        assert!(tokio::fs::try_exists(&sig_file).await.unwrap());

        // Signature-backed load succeeds.
        let store_ok = PeersStore::load(peers_file.clone(), Arc::clone(&identity))
            .await
            .unwrap();
        assert_eq!(store_ok.list().await.len(), 1);

        // Tampering the peers.yml without updating the signature should be rejected.
        tokio::fs::write(&peers_file, "peers: {}\n").await.unwrap();
        let err = PeersStore::load(peers_file.clone(), Arc::clone(&identity))
            .await
            .err()
            .unwrap();
        assert!(err.contains("signature"), "{err}");

        // Missing signature file is tolerated (backwards compatible) with a warning.
        tokio::fs::remove_file(&sig_file).await.unwrap();
        let store_missing_sig = PeersStore::load(peers_file.clone(), Arc::clone(&identity))
            .await
            .unwrap();
        assert_eq!(store_missing_sig.list().await.len(), 0);
    }
}
