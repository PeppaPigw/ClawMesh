from __future__ import annotations

import base64
import hashlib
import json
import os
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
)

_KEYFILE_ENCRYPTION_VERSION = 1
_KEYFILE_AAD = b"clawmesh:keyfile:v1"

_KEYFILE_SCRYPT_N = 32768
_KEYFILE_SCRYPT_R = 8
_KEYFILE_SCRYPT_P = 1

_KEYFILE_SALT_LEN = 16
_KEYFILE_NONCE_LEN = 12


def _utc_rfc3339() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def fingerprint_for_public_key(public_key_bytes: bytes) -> str:
    digest = hashlib.sha256(public_key_bytes).digest()
    hex16 = digest[:8].hex().upper()
    return f"{hex16[0:4]}-{hex16[4:8]}-{hex16[8:12]}-{hex16[12:16]}"


@dataclass(frozen=True)
class KeyMaterial:
    private_key_hex: str
    public_key_hex: str
    created_at: str

    @property
    def private_key_bytes(self) -> bytes:
        return bytes.fromhex(self.private_key_hex)

    @property
    def public_key_bytes(self) -> bytes:
        return bytes.fromhex(self.public_key_hex)

    @property
    def fingerprint(self) -> str:
        return fingerprint_for_public_key(self.public_key_bytes)

    def to_json(self) -> dict[str, Any]:
        return {
            "private_key": self.private_key_hex,
            "public_key": self.public_key_hex,
            "created_at": self.created_at,
        }


def load_key(key_path: Path) -> KeyMaterial:
    raw = json.loads(key_path.read_text(encoding="utf-8"))
    if "encryption" in raw:
        passphrase = os.environ.get("CLAWMESH_KEY_PASSPHRASE", "")
        if not passphrase:
            raise ValueError("encrypted key file: set CLAWMESH_KEY_PASSPHRASE to decrypt key.json")

        private_bytes = _decrypt_private_key(dict(raw["encryption"]), passphrase)
        private = Ed25519PrivateKey.from_private_bytes(private_bytes)
        public_bytes = private.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)

        expected_pub = bytes.fromhex(str(raw["public_key"]))
        if public_bytes != expected_pub:
            raise ValueError("public_key does not match private key")

        return KeyMaterial(
            private_key_hex=private_bytes.hex(),
            public_key_hex=public_bytes.hex(),
            created_at=str(raw.get("created_at", "")),
        )

    return KeyMaterial(
        private_key_hex=str(raw["private_key"]),
        public_key_hex=str(raw["public_key"]),
        created_at=str(raw.get("created_at", "")),
    )


def generate_keypair(key_path: Path, pub_path: Path) -> KeyMaterial:
    key_path.parent.mkdir(parents=True, exist_ok=True)
    private = Ed25519PrivateKey.generate()
    private_bytes = private.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())
    public_bytes = private.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)

    material = KeyMaterial(
        private_key_hex=private_bytes.hex(),
        public_key_hex=public_bytes.hex(),
        created_at=_utc_rfc3339(),
    )

    passphrase = os.environ.get("CLAWMESH_KEY_PASSPHRASE", "")
    if passphrase:
        enc = _encrypt_private_key(private_bytes, passphrase)
        doc: dict[str, Any] = {
            "public_key": material.public_key_hex,
            "created_at": material.created_at,
            "encryption": enc,
        }
    else:
        doc = material.to_json()

    key_path.write_text(json.dumps(doc, indent=2), encoding="utf-8")
    pub_path.write_text(material.public_key_hex, encoding="utf-8")

    if os.name == "posix":
        os.chmod(key_path, 0o600)

    return material


def _derive_scrypt_key(passphrase: str, salt: bytes, *, n: int, r: int, p: int) -> bytes:
    if not passphrase:
        raise ValueError("empty passphrase is not allowed")
    kdf = Scrypt(salt=salt, length=32, n=n, r=r, p=p)
    return kdf.derive(passphrase.encode("utf-8"))


def _encrypt_private_key(private_bytes: bytes, passphrase: str) -> dict[str, Any]:
    if len(private_bytes) != 32:
        raise ValueError("invalid private key length")

    salt = os.urandom(_KEYFILE_SALT_LEN)
    nonce = os.urandom(_KEYFILE_NONCE_LEN)
    key = _derive_scrypt_key(
        passphrase,
        salt,
        n=_KEYFILE_SCRYPT_N,
        r=_KEYFILE_SCRYPT_R,
        p=_KEYFILE_SCRYPT_P,
    )
    ct = AESGCM(key).encrypt(nonce, private_bytes, _KEYFILE_AAD)

    return {
        "version": _KEYFILE_ENCRYPTION_VERSION,
        "kdf": "scrypt",
        "n": _KEYFILE_SCRYPT_N,
        "r": _KEYFILE_SCRYPT_R,
        "p": _KEYFILE_SCRYPT_P,
        "salt_b64": base64.b64encode(salt).decode("ascii"),
        "cipher": "aes-256-gcm",
        "nonce_b64": base64.b64encode(nonce).decode("ascii"),
        "ciphertext_b64": base64.b64encode(ct).decode("ascii"),
    }


def _decrypt_private_key(enc: dict[str, Any], passphrase: str) -> bytes:
    if int(enc.get("version", 0)) != _KEYFILE_ENCRYPTION_VERSION:
        raise ValueError(f"unsupported key encryption version: {enc.get('version')}")
    if str(enc.get("kdf", "")) != "scrypt":
        raise ValueError(f"unsupported kdf: {enc.get('kdf')}")
    if str(enc.get("cipher", "")) != "aes-256-gcm":
        raise ValueError(f"unsupported cipher: {enc.get('cipher')}")

    salt = base64.b64decode(str(enc["salt_b64"]))
    nonce = base64.b64decode(str(enc["nonce_b64"]))
    ct = base64.b64decode(str(enc["ciphertext_b64"]))

    if len(nonce) != _KEYFILE_NONCE_LEN:
        raise ValueError("invalid nonce length")

    n = int(enc.get("n", _KEYFILE_SCRYPT_N))
    r = int(enc.get("r", _KEYFILE_SCRYPT_R))
    p = int(enc.get("p", _KEYFILE_SCRYPT_P))
    key = _derive_scrypt_key(passphrase, salt, n=n, r=r, p=p)

    try:
        pt = AESGCM(key).decrypt(nonce, ct, _KEYFILE_AAD)
    except InvalidTag as e:
        raise ValueError("decrypt failed (wrong passphrase or corrupted key file)") from e

    if len(pt) != 32:
        raise ValueError("invalid private key length after decrypt")
    return pt


def signing_message(
    method: str,
    path: str,
    timestamp: str,
    nonce: str,
    content_type: str,
    body_bytes: bytes,
) -> bytes:
    ct = str(content_type or "").strip().lower()
    parts = [
        method.upper().encode("utf-8"),
        b"\n",
        path.encode("utf-8"),
        b"\n",
        timestamp.encode("utf-8"),
        b"\n",
        nonce.encode("utf-8"),
        b"\n",
        ct.encode("utf-8"),
        b"\n",
        body_bytes,
    ]
    return b"".join(parts)


def sign_request(
    key: KeyMaterial,
    *,
    method: str,
    path: str,
    timestamp: str,
    nonce: str,
    content_type: str,
    body_bytes: bytes,
) -> str:
    private = Ed25519PrivateKey.from_private_bytes(key.private_key_bytes)
    msg = signing_message(method, path, timestamp, nonce, content_type, body_bytes)
    sig = private.sign(msg)
    return base64.b64encode(sig).decode("ascii")


def json_bytes(obj: Any) -> bytes:
    return json.dumps(obj, separators=(",", ":"), ensure_ascii=False).encode("utf-8")

