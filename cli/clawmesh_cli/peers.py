from __future__ import annotations

import base64
import json
import os
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import yaml
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from .crypto import KeyMaterial


def _utc_rfc3339() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


@dataclass(frozen=True)
class PeerEntry:
    name: str
    public_key: str
    added_at: str
    groups: list[str]
    url: str | None = None
    last_seen_url: str | None = None

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "name": self.name,
            "public_key": self.public_key,
            "added_at": self.added_at,
        }
        if self.groups:
            out["groups"] = list(self.groups)
        if self.url:
            out["url"] = self.url
        if self.last_seen_url:
            out["last_seen_url"] = self.last_seen_url
        return out


def load_peers(path: Path) -> dict[str, PeerEntry]:
    if not path.exists():
        return {}
    raw = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    peers = raw.get("peers") or {}
    out: dict[str, PeerEntry] = {}
    for fp, ent in peers.items():
        raw_groups = ent.get("groups") if isinstance(ent, dict) else None
        groups: list[str] = []
        if isinstance(raw_groups, list):
            for g in raw_groups:
                gs = str(g).strip()
                if gs:
                    groups.append(gs)
        groups = sorted(set(groups))
        out[str(fp)] = PeerEntry(
            name=str(ent.get("name", "unknown")),
            public_key=str(ent.get("public_key", "")),
            added_at=str(ent.get("added_at", "")),
            groups=groups,
            url=str(ent.get("url")) if ent.get("url") else None,
            last_seen_url=str(ent.get("last_seen_url")) if ent.get("last_seen_url") else None,
        )
    return out


_PEERS_SIG_VERSION = 1


def _peers_sig_path(peers_file: Path) -> Path:
    return peers_file.with_name(peers_file.name + ".sig")


def _chmod_0600_best_effort(path: Path) -> None:
    try:
        if os.name != "posix":
            return
        os.chmod(path, 0o600)
    except Exception:
        return


def _write_peers_signature(peers_file: Path, key: KeyMaterial) -> None:
    sig_path = _peers_sig_path(peers_file)
    raw = peers_file.read_bytes()
    private = Ed25519PrivateKey.from_private_bytes(key.private_key_bytes)
    sig = private.sign(raw)
    doc = {"version": _PEERS_SIG_VERSION, "signature_b64": base64.b64encode(sig).decode("ascii")}
    sig_path.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
    _chmod_0600_best_effort(sig_path)


def save_peers(path: Path, peers: dict[str, PeerEntry], *, key: KeyMaterial) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    doc = {"peers": {fp: ent.to_dict() for fp, ent in peers.items()}}
    path.write_text(yaml.safe_dump(doc, sort_keys=True), encoding="utf-8")
    _chmod_0600_best_effort(path)
    _write_peers_signature(path, key)


def upsert_peer(path: Path, fingerprint: str, entry: PeerEntry, *, key: KeyMaterial) -> None:
    peers = load_peers(path)
    peers[fingerprint] = entry
    save_peers(path, peers, key=key)


def new_peer(
    name: str,
    public_key_hex: str,
    *,
    url: str | None = None,
    groups: list[str] | None = None,
) -> PeerEntry:
    return PeerEntry(
        name=name,
        public_key=public_key_hex,
        added_at=_utc_rfc3339(),
        groups=sorted(set(groups or [])),
        url=url,
    )
