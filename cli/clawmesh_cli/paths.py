from __future__ import annotations

import os
from pathlib import Path


def clawmesh_home() -> Path:
    env = os.environ.get("CLAWMESH_HOME")
    if env:
        return Path(env).expanduser().resolve()
    return Path.home().joinpath(".clawmesh")


def key_file() -> Path:
    return clawmesh_home().joinpath("key.json")


def public_key_file() -> Path:
    return clawmesh_home().joinpath("key.pub")


def peers_file() -> Path:
    return clawmesh_home().joinpath("peers.yml")


def config_file() -> Path:
    return clawmesh_home().joinpath("config.yml")


def job_cache_file() -> Path:
    return clawmesh_home().joinpath("job_cache.jsonl")
