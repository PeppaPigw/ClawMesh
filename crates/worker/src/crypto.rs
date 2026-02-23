// SPDX-License-Identifier: MIT

use std::path::Path;

use aes_gcm::aead::{Aead as _, Payload};
use aes_gcm::{Aes256Gcm, KeyInit as _, Nonce};
use base64::Engine as _;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use rand_core::OsRng;
use rand_core::RngCore as _;
use scrypt::Params as ScryptParams;
use scrypt::scrypt;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use time::OffsetDateTime;

const KEYFILE_ENCRYPTION_VERSION: u32 = 1;
const KEYFILE_AAD: &[u8] = b"clawmesh:keyfile:v1";

const KEYFILE_SCRYPT_N: u32 = 32768;
const KEYFILE_SCRYPT_R: u32 = 8;
const KEYFILE_SCRYPT_P: u32 = 1;

const KEYFILE_SALT_LEN: usize = 16;
const KEYFILE_NONCE_LEN: usize = 12;

#[derive(Debug, Clone)]
pub struct DeviceIdentity {
    pub signing_key: SigningKey,
    pub verifying_key: VerifyingKey,
    pub fingerprint: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct KeyFile {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    private_key: Option<String>,
    public_key: String,
    created_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    encryption: Option<KeyEncryption>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct KeyEncryption {
    version: u32,
    kdf: String,
    n: u32,
    r: u32,
    p: u32,
    salt_b64: String,
    cipher: String,
    nonce_b64: String,
    ciphertext_b64: String,
}

impl DeviceIdentity {
    pub async fn load_or_generate(
        key_file: &Path,
        public_key_file: &Path,
        passphrase: Option<&str>,
        require_key_encryption: bool,
    ) -> Result<Self, String> {
        if tokio::fs::try_exists(key_file)
            .await
            .map_err(|e| e.to_string())?
        {
            let raw = tokio::fs::read_to_string(key_file)
                .await
                .map_err(|e| e.to_string())?;
            let parsed: KeyFile = serde_json::from_str(&raw).map_err(|e| e.to_string())?;
            if require_key_encryption && parsed.encryption.is_none() {
                return Err(
                    "key file is not encrypted, but require_key_encryption is enabled".to_string(),
                );
            }
            let priv_bytes = match (parsed.private_key.as_deref(), parsed.encryption.as_ref()) {
                (Some(hex_priv), _) => hex::decode(hex_priv).map_err(|e| e.to_string())?,
                (None, Some(enc)) => {
                    let Some(passphrase) = passphrase else {
                        return Err(
                            "encrypted key file: set CLAWMESH_KEY_PASSPHRASE to decrypt key.json"
                                .to_string(),
                        );
                    };
                    decrypt_private_key(enc, passphrase)?
                }
                (None, None) => return Err("invalid key file: missing private key".to_string()),
            };
            let signing_key = SigningKey::from_bytes(
                priv_bytes
                    .as_slice()
                    .try_into()
                    .map_err(|_| "invalid private key length")?,
            );
            let verifying_key = signing_key.verifying_key();
            let expected_pub = hex::decode(parsed.public_key).map_err(|e| e.to_string())?;
            if expected_pub.as_slice() != verifying_key.as_bytes() {
                return Err("public_key does not match private key".to_string());
            }
            let fingerprint = fingerprint_for_key(&verifying_key);
            Ok(Self {
                signing_key,
                verifying_key,
                fingerprint,
            })
        } else {
            if require_key_encryption && passphrase.is_none() {
                return Err("require_key_encryption is enabled: set CLAWMESH_KEY_PASSPHRASE to generate an encrypted key.json".to_string());
            }
            let signing_key = SigningKey::generate(&mut OsRng);
            let verifying_key = signing_key.verifying_key();
            let fingerprint = fingerprint_for_key(&verifying_key);

            write_key_files(
                key_file,
                public_key_file,
                &signing_key,
                &verifying_key,
                passphrase,
            )
            .await
            .map_err(|e| e.to_string())?;

            Ok(Self {
                signing_key,
                verifying_key,
                fingerprint,
            })
        }
    }

    pub fn sign(&self, msg: &[u8]) -> Signature {
        self.signing_key.sign(msg)
    }

    pub fn verify(verifying_key: &VerifyingKey, msg: &[u8], sig: &Signature) -> bool {
        verifying_key.verify_strict(msg, sig).is_ok()
    }
}

pub fn fingerprint_for_key(key: &VerifyingKey) -> String {
    let mut hasher = Sha256::new();
    hasher.update(key.as_bytes());
    let digest = hasher.finalize();
    let first8 = &digest[..8];
    let hex16 = hex::encode_upper(first8);
    format!(
        "{}-{}-{}-{}",
        &hex16[0..4],
        &hex16[4..8],
        &hex16[8..12],
        &hex16[12..16]
    )
}

async fn write_key_files(
    key_file: &Path,
    public_key_file: &Path,
    signing_key: &SigningKey,
    verifying_key: &VerifyingKey,
    passphrase: Option<&str>,
) -> Result<(), std::io::Error> {
    let created_at = OffsetDateTime::now_utc()
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_string());

    let public_key = hex::encode(verifying_key.as_bytes());
    let keyfile = match passphrase {
        Some(passphrase) => KeyFile {
            private_key: None,
            public_key: public_key.clone(),
            created_at,
            encryption: Some(
                encrypt_private_key(&signing_key.to_bytes(), passphrase)
                    .map_err(|e| std::io::Error::other(format!("encrypt key file: {e}")))?,
            ),
        },
        None => KeyFile {
            private_key: Some(hex::encode(signing_key.to_bytes())),
            public_key: public_key.clone(),
            created_at,
            encryption: None,
        },
    };
    let raw = serde_json::to_string_pretty(&keyfile).unwrap_or_default();

    tokio::fs::write(key_file, raw).await?;
    tokio::fs::write(public_key_file, public_key).await?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let perms = std::fs::Permissions::from_mode(0o600);
        tokio::fs::set_permissions(key_file, perms).await?;
    }

    Ok(())
}

fn encrypt_private_key(priv_bytes: &[u8], passphrase: &str) -> Result<KeyEncryption, String> {
    if passphrase.is_empty() {
        return Err("empty passphrase is not allowed".to_string());
    }
    if priv_bytes.len() != 32 {
        return Err("invalid private key length".to_string());
    }

    let mut salt = [0_u8; KEYFILE_SALT_LEN];
    let mut nonce = [0_u8; KEYFILE_NONCE_LEN];
    OsRng.fill_bytes(&mut salt);
    OsRng.fill_bytes(&mut nonce);

    let derived_key = derive_scrypt_key(
        passphrase,
        &salt,
        KEYFILE_SCRYPT_N,
        KEYFILE_SCRYPT_R,
        KEYFILE_SCRYPT_P,
    )?;
    let cipher = Aes256Gcm::new_from_slice(&derived_key).map_err(|_| "invalid AES key")?;
    let ciphertext = cipher
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: priv_bytes,
                aad: KEYFILE_AAD,
            },
        )
        .map_err(|_| "encrypt failed")?;

    Ok(KeyEncryption {
        version: KEYFILE_ENCRYPTION_VERSION,
        kdf: "scrypt".to_string(),
        n: KEYFILE_SCRYPT_N,
        r: KEYFILE_SCRYPT_R,
        p: KEYFILE_SCRYPT_P,
        salt_b64: base64::engine::general_purpose::STANDARD.encode(salt),
        cipher: "aes-256-gcm".to_string(),
        nonce_b64: base64::engine::general_purpose::STANDARD.encode(nonce),
        ciphertext_b64: base64::engine::general_purpose::STANDARD.encode(ciphertext),
    })
}

fn decrypt_private_key(enc: &KeyEncryption, passphrase: &str) -> Result<Vec<u8>, String> {
    if enc.version != KEYFILE_ENCRYPTION_VERSION {
        return Err(format!(
            "unsupported key encryption version: {}",
            enc.version
        ));
    }
    if enc.kdf != "scrypt" {
        return Err(format!("unsupported kdf: {}", enc.kdf));
    }
    if enc.cipher != "aes-256-gcm" {
        return Err(format!("unsupported cipher: {}", enc.cipher));
    }
    if passphrase.is_empty() {
        return Err("empty passphrase is not allowed".to_string());
    }

    let salt = base64::engine::general_purpose::STANDARD
        .decode(enc.salt_b64.as_bytes())
        .map_err(|_| "invalid base64 salt")?;
    let nonce = base64::engine::general_purpose::STANDARD
        .decode(enc.nonce_b64.as_bytes())
        .map_err(|_| "invalid base64 nonce")?;
    let ciphertext = base64::engine::general_purpose::STANDARD
        .decode(enc.ciphertext_b64.as_bytes())
        .map_err(|_| "invalid base64 ciphertext")?;

    if salt.len() < 8 {
        return Err("invalid salt length".to_string());
    }
    if nonce.len() != KEYFILE_NONCE_LEN {
        return Err("invalid nonce length".to_string());
    }

    let derived_key = derive_scrypt_key(passphrase, &salt, enc.n, enc.r, enc.p)?;
    let cipher = Aes256Gcm::new_from_slice(&derived_key).map_err(|_| "invalid AES key")?;
    let plaintext = cipher
        .decrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: ciphertext.as_slice(),
                aad: KEYFILE_AAD,
            },
        )
        .map_err(|_| "decrypt failed (wrong passphrase or corrupted key file)")?;
    Ok(plaintext)
}

fn derive_scrypt_key(
    passphrase: &str,
    salt: &[u8],
    n: u32,
    r: u32,
    p: u32,
) -> Result<[u8; 32], String> {
    if n == 0 || (n & (n - 1)) != 0 {
        return Err("invalid scrypt parameter: n must be a power of two".to_string());
    }
    let log_n = n.trailing_zeros() as u8;
    let params =
        ScryptParams::new(log_n, r, p, 32).map_err(|_| "invalid scrypt parameters".to_string())?;
    let mut out = [0_u8; 32];
    scrypt(passphrase.as_bytes(), salt, &params, &mut out)
        .map_err(|_| "scrypt failed".to_string())?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::Signer;
    use uuid::Uuid;

    #[test]
    fn fingerprint_format_is_stable() {
        let signing_key = SigningKey::generate(&mut OsRng);
        let verifying_key = signing_key.verifying_key();
        let fp = fingerprint_for_key(&verifying_key);
        assert_eq!(fp.len(), 19);
        assert_eq!(&fp[4..5], "-");
        assert_eq!(&fp[9..10], "-");
        assert_eq!(&fp[14..15], "-");
    }

    #[test]
    fn sign_and_verify_roundtrip() {
        let signing_key = SigningKey::generate(&mut OsRng);
        let verifying_key = signing_key.verifying_key();
        let msg = b"hello";
        let sig = signing_key.sign(msg);
        assert!(verifying_key.verify_strict(msg, &sig).is_ok());
        assert!(verifying_key.verify_strict(b"tamper", &sig).is_err());
    }

    #[tokio::test]
    async fn encrypted_key_file_roundtrip() {
        let dir = std::env::temp_dir().join(format!("clawmesh-key-{}", Uuid::new_v4()));
        tokio::fs::create_dir_all(&dir).await.unwrap();
        let key_file = dir.join("key.json");
        let pub_file = dir.join("key.pub");

        let passphrase = "correct horse battery staple";
        let id1 = DeviceIdentity::load_or_generate(&key_file, &pub_file, Some(passphrase), true)
            .await
            .unwrap();
        let id2 = DeviceIdentity::load_or_generate(&key_file, &pub_file, Some(passphrase), true)
            .await
            .unwrap();
        assert_eq!(id1.fingerprint, id2.fingerprint);
    }

    #[tokio::test]
    async fn encrypted_key_file_rejects_wrong_passphrase() {
        let dir = std::env::temp_dir().join(format!("clawmesh-key-{}", Uuid::new_v4()));
        tokio::fs::create_dir_all(&dir).await.unwrap();
        let key_file = dir.join("key.json");
        let pub_file = dir.join("key.pub");

        let passphrase = "passphrase-one";
        DeviceIdentity::load_or_generate(&key_file, &pub_file, Some(passphrase), true)
            .await
            .unwrap();

        let err = DeviceIdentity::load_or_generate(&key_file, &pub_file, Some("wrong"), true)
            .await
            .err()
            .unwrap();
        assert!(err.contains("decrypt failed"), "{err}");
    }

    #[tokio::test]
    async fn encrypted_key_file_requires_passphrase() {
        let dir = std::env::temp_dir().join(format!("clawmesh-key-{}", Uuid::new_v4()));
        tokio::fs::create_dir_all(&dir).await.unwrap();
        let key_file = dir.join("key.json");
        let pub_file = dir.join("key.pub");

        let passphrase = "passphrase-one";
        DeviceIdentity::load_or_generate(&key_file, &pub_file, Some(passphrase), true)
            .await
            .unwrap();

        let err = DeviceIdentity::load_or_generate(&key_file, &pub_file, None, true)
            .await
            .err()
            .unwrap();
        assert!(err.contains("CLAWMESH_KEY_PASSPHRASE"), "{err}");
    }

    #[tokio::test]
    async fn require_key_encryption_rejects_plaintext_key_file() {
        let dir = std::env::temp_dir().join(format!("clawmesh-key-{}", Uuid::new_v4()));
        tokio::fs::create_dir_all(&dir).await.unwrap();
        let key_file = dir.join("key.json");
        let pub_file = dir.join("key.pub");

        DeviceIdentity::load_or_generate(&key_file, &pub_file, None, false)
            .await
            .unwrap();

        let err = DeviceIdentity::load_or_generate(&key_file, &pub_file, None, true)
            .await
            .err()
            .unwrap();
        assert!(err.contains("not encrypted"), "{err}");
    }

    #[tokio::test]
    async fn require_key_encryption_requires_passphrase_on_first_run() {
        let dir = std::env::temp_dir().join(format!("clawmesh-key-{}", Uuid::new_v4()));
        tokio::fs::create_dir_all(&dir).await.unwrap();
        let key_file = dir.join("key.json");
        let pub_file = dir.join("key.pub");

        let err = DeviceIdentity::load_or_generate(&key_file, &pub_file, None, true)
            .await
            .err()
            .unwrap();
        assert!(err.contains("CLAWMESH_KEY_PASSPHRASE"), "{err}");
    }
}
