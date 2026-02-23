from __future__ import annotations

import hashlib
import json
import os
import shutil
import socket
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import replace
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

import typer
from rich.console import Console
from rich.table import Table

from . import __version__
from .audit_export import export_audit_to_csv, export_audit_to_sqlite
from .audit_verify import verify_audit_entries
from .crypto import generate_keypair, load_key
from .evidence import extract_sha256_from_summary, sha256_prefixed, verify_evidence_records
from .http_client import ClawMeshHttpClient, iter_sse_json
from .job_cache import (
    JobCacheEntry,
    append_job_cache_entry,
    find_latest_by_job_id,
    read_last_entries,
)
from .job import load_job, to_plan_request
from .mcp_server import run_stdio_server
from .paths import config_file, job_cache_file, key_file, peers_file, public_key_file
from .peers import new_peer, upsert_peer

app = typer.Typer(add_completion=False, no_args_is_help=True)
job_cache_app = typer.Typer(no_args_is_help=True)
app.add_typer(job_cache_app, name="job-cache")
group_app = typer.Typer(no_args_is_help=True)
app.add_typer(group_app, name="group")
console = Console()


def _version_callback(value: bool) -> None:
    if value:
        typer.echo(f"clawmesh {__version__}")
        raise typer.Exit()


@app.callback()
def _root(
    version: bool = typer.Option(
        False,
        "--version",
        "-V",
        callback=_version_callback,
        is_eager=True,
        help="Show version and exit",
    ),
) -> None:
    return


def _print_json(obj: object) -> None:
    print(json.dumps(obj, ensure_ascii=False))


def _default_worker_url() -> str:
    return "http://127.0.0.1:9340"


def _validate_group_name(name: str) -> str:
    g = str(name).strip()
    if not g:
        raise ValueError("group name is required")
    if len(g) > 64:
        raise ValueError("group name too long (max 64)")
    # Conservative: allow only simple tokens so YAML stays clean and shell-friendly.
    for ch in g:
        if not (ch.isalnum() or ch in ("-", "_", ".")):
            raise ValueError("group name contains invalid characters (allowed: a-zA-Z0-9-_. )")
    return g


def _extract_job_result_summary(obj: object) -> tuple[str, str, str]:
    """
    Returns (status, job_id, evidence_head_hash) if this looks like a JobResult JSON object.
    """
    if not isinstance(obj, dict):
        return ("", "", "")
    status = str(obj.get("status") or "")
    job_id = str(obj.get("job_id") or "")
    head = str(obj.get("evidence_head_hash") or "")
    return (status, job_id, head)


def _compute_aggregate_job_rows(
    worker_urls: list[str],
    plans: dict[str, dict[str, object]],
    commits: dict[str, dict[str, object]] | None = None,
) -> list[dict[str, object]]:
    rows: list[dict[str, object]] = []
    commits = commits or {}

    for worker in worker_urls:
        plan_res = plans.get(worker)
        if not isinstance(plan_res, dict):
            rows.append(
                {
                    "worker": worker,
                    "ok": False,
                    "status": "plan_error",
                    "job_id": "",
                    "evidence_head_hash": "",
                    "duration_ms": 0,
                    "error": "missing plan result",
                }
            )
            continue

        plan_ms = int(plan_res.get("duration_ms") or 0)
        if not plan_res.get("ok"):
            rows.append(
                {
                    "worker": worker,
                    "ok": False,
                    "status": "plan_error",
                    "job_id": "",
                    "evidence_head_hash": "",
                    "duration_ms": plan_ms,
                    "error": str(plan_res.get("error") or "plan failed"),
                }
            )
            continue

        plan = plan_res.get("plan")
        if not isinstance(plan, dict):
            rows.append(
                {
                    "worker": worker,
                    "ok": False,
                    "status": "plan_error",
                    "job_id": "",
                    "evidence_head_hash": "",
                    "duration_ms": plan_ms,
                    "error": "invalid plan response",
                }
            )
            continue

        commit_required = bool(plan.get("commit_required"))
        if not commit_required:
            imm = plan.get("immediate")
            status, job_id, head = _extract_job_result_summary(imm)
            job_ok = status == "completed"
            rows.append(
                {
                    "worker": worker,
                    "ok": job_ok,
                    "status": status or "unknown",
                    "job_id": job_id,
                    "evidence_head_hash": head,
                    "duration_ms": plan_ms,
                    "error": "",
                }
            )
            continue

        commit_res = commits.get(worker)
        if not isinstance(commit_res, dict):
            rows.append(
                {
                    "worker": worker,
                    "ok": False,
                    "status": "commit_error",
                    "job_id": str(plan.get("job_id") or ""),
                    "evidence_head_hash": "",
                    "duration_ms": plan_ms,
                    "error": "missing commit result",
                }
            )
            continue

        commit_ms = int(commit_res.get("duration_ms") or 0)
        if not commit_res.get("ok"):
            rows.append(
                {
                    "worker": worker,
                    "ok": False,
                    "status": "commit_error",
                    "job_id": str(plan.get("job_id") or ""),
                    "evidence_head_hash": "",
                    "duration_ms": plan_ms + commit_ms,
                    "error": str(commit_res.get("error") or "commit failed"),
                }
            )
            continue

        result = commit_res.get("result")
        status, job_id, head = _extract_job_result_summary(result)
        job_ok = status == "completed"
        rows.append(
            {
                "worker": worker,
                "ok": job_ok,
                "status": status or "unknown",
                "job_id": job_id,
                "evidence_head_hash": head,
                "duration_ms": plan_ms + commit_ms,
                "error": "",
            }
        )

    return rows


def _print_aggregate_job_table(rows: list[dict[str, object]]) -> None:
    if not rows:
        console.print("no results")
        return

    t = Table(title="Aggregated Job Results", show_header=True, header_style="bold")
    t.add_column("worker", overflow="fold")
    t.add_column("status")
    t.add_column("duration_ms", justify="right")
    t.add_column("job_id", overflow="fold")
    t.add_column("evidence_head_hash", overflow="fold")
    t.add_column("error", overflow="fold")

    for r in rows:
        if not isinstance(r, dict):
            continue
        status = str(r.get("status") or "")
        ok = bool(r.get("ok"))
        if status and ok and status not in ("failed", "commit_error", "plan_error"):
            status_disp = f"[green]{status}[/green]"
        elif status == "failed":
            status_disp = f"[red]{status}[/red]"
        elif status.endswith("_error") or not ok:
            status_disp = f"[red]{status or 'error'}[/red]"
        else:
            status_disp = status

        t.add_row(
            str(r.get("worker") or ""),
            status_disp,
            str(r.get("duration_ms") or ""),
            str(r.get("job_id") or ""),
            str(r.get("evidence_head_hash") or ""),
            str(r.get("error") or ""),
        )

    console.print(t)


@group_app.command("list")
def group_list(json_out: bool = typer.Option(False, "--json", help="Output pure JSON")) -> None:
    from .peers import load_peers

    peers = load_peers(peers_file())
    groups: dict[str, list[dict[str, object]]] = {}
    for fp, ent in peers.items():
        for g in ent.groups:
            groups.setdefault(g, []).append(
                {
                    "fingerprint": fp,
                    "name": ent.name,
                    "url": ent.url,
                    "last_seen_url": ent.last_seen_url,
                }
            )

    out = {"ok": True, "groups": groups}
    if json_out:
        _print_json(out)
        return

    if not groups:
        console.print("no groups defined")
        return

    t = Table(title="Peer Groups", show_header=True, header_style="bold")
    t.add_column("Group")
    t.add_column("Peers")
    for g in sorted(groups.keys()):
        peers_list = groups[g]
        labels = []
        for p in peers_list:
            name = str(p.get("name") or "")
            fp = str(p.get("fingerprint") or "")
            labels.append(f"{name} ({fp})".strip())
        t.add_row(g, ", ".join(labels))
    console.print(t)


@group_app.command("add")
def group_add(
    group: str = typer.Argument(..., help="Group name"),
    fingerprints: list[str] = typer.Argument(..., help="Peer fingerprint(s) to add"),
) -> None:
    try:
        group = _validate_group_name(group)
    except Exception as e:
        console.print(str(e))
        raise typer.Exit(code=2)

    key_path = key_file()
    if not key_path.exists():
        console.print("Run `clawmesh init` first")
        raise typer.Exit(code=2)
    key = load_key(key_path)

    from .peers import load_peers, save_peers

    peers = load_peers(peers_file())
    if not peers:
        console.print("no peers found (pair first)")
        raise typer.Exit(code=2)

    changed = 0
    for fp in fingerprints:
        f = str(fp).strip()
        if not f:
            continue
        if f not in peers:
            console.print(f"unknown fingerprint: {f}")
            raise typer.Exit(code=2)
        ent = peers[f]
        if group in ent.groups:
            continue
        peers[f] = replace(ent, groups=sorted(set(ent.groups + [group])))
        changed += 1

    if changed == 0:
        console.print("no changes")
        return

    save_peers(peers_file(), peers, key=key)
    console.print(f"added group={group} to {changed} peer(s)")


@group_app.command("remove")
def group_remove(
    group: str = typer.Argument(..., help="Group name"),
    fingerprints: list[str] = typer.Argument(..., help="Peer fingerprint(s) to remove"),
) -> None:
    try:
        group = _validate_group_name(group)
    except Exception as e:
        console.print(str(e))
        raise typer.Exit(code=2)

    key_path = key_file()
    if not key_path.exists():
        console.print("Run `clawmesh init` first")
        raise typer.Exit(code=2)
    key = load_key(key_path)

    from .peers import load_peers, save_peers

    peers = load_peers(peers_file())
    if not peers:
        console.print("no peers found")
        raise typer.Exit(code=2)

    changed = 0
    for fp in fingerprints:
        f = str(fp).strip()
        if not f:
            continue
        if f not in peers:
            console.print(f"unknown fingerprint: {f}")
            raise typer.Exit(code=2)
        ent = peers[f]
        if group not in ent.groups:
            continue
        new_groups = [g for g in ent.groups if g != group]
        peers[f] = replace(ent, groups=sorted(set(new_groups)))
        changed += 1

    if changed == 0:
        console.print("no changes")
        return

    save_peers(peers_file(), peers, key=key)
    console.print(f"removed group={group} from {changed} peer(s)")


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while True:
            chunk = f.read(1024 * 128)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def _detect_browser_path() -> Path | None:
    env = os.environ.get("CLAWMESH_BROWSER_PATH")
    if env:
        p = Path(env).expanduser()
        return p if p.exists() else None

    candidates: list[Path] = []
    for name in ("chromium", "chromium-browser", "google-chrome", "google-chrome-stable"):
        w = shutil.which(name)
        if w:
            candidates.append(Path(w))

    # macOS common paths
    candidates.extend(
        [
            Path("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"),
            Path("/Applications/Chromium.app/Contents/MacOS/Chromium"),
            Path("/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge"),
        ]
    )

    for p in candidates:
        if p.exists():
            return p
    return None


def _install_agent_browser(home: Path) -> Path | None:
    node = shutil.which("node")
    npm = shutil.which("npm")
    if not node or not npm:
        console.print("Node.js/npm not found; skipping agent-browser install")
        return None

    template_dir = Path(__file__).resolve().parent.joinpath("agent_browser")
    if not template_dir.exists():
        console.print("agent-browser template missing; skipping install")
        return None

    target_dir = home.joinpath("agent-browser")
    target_dir.mkdir(parents=True, exist_ok=True)
    for name in ("package.json", "package-lock.json", "runner.mjs"):
        src = template_dir.joinpath(name)
        if src.exists():
            target_dir.joinpath(name).write_text(src.read_text(encoding="utf-8"), encoding="utf-8")

    if not target_dir.joinpath("node_modules").exists():
        console.print("Installing agent-browser dependencies (npm ci --ignore-scripts)…")
        subprocess.check_call([npm, "ci", "--ignore-scripts"], cwd=str(target_dir))

    return target_dir


@app.command()
def init() -> None:
    home = key_file().parent
    home.mkdir(parents=True, exist_ok=True)

    if key_file().exists():
        key = load_key(key_file())
    else:
        key = generate_keypair(key_file(), public_key_file())

    agent_dir = _install_agent_browser(home)
    browser = _detect_browser_path()
    browser_sha256 = _sha256_file(browser) if browser else None

    if not config_file().exists():
        cfg: dict[str, object] = {
            "bind": "127.0.0.1:9340",
            "plan_ttl_seconds": 300,
            "nonce_ttl_seconds": 600,
            "timestamp_tolerance_seconds": 30,
            "layer_c_enabled": False,
            "evidence_compress_after_bytes": 50 * 1024 * 1024,
            "audit_rotate_max_bytes": 50 * 1024 * 1024,
            "audit_rotate_keep": 5,
        }
        if agent_dir and browser and browser_sha256:
            cfg.update(
                {
                    "executor": "playwright",
                    "node_binary": "node",
                    "agent_browser_dir": str(agent_dir),
                    "browser_path": str(browser),
                    "browser_allowed_sha256": [browser_sha256],
                }
            )
        else:
            cfg.update({"executor": "mock"})
        import yaml

        config_file().write_text(yaml.safe_dump(cfg, sort_keys=True), encoding="utf-8")

    console.print("ClawMesh initialized")
    console.print(f"Home: {home}")
    console.print(f"Fingerprint: {key.fingerprint}")
    if agent_dir:
        console.print(f"Agent-browser dir: {agent_dir}")
    if browser:
        console.print(f"Browser: {browser}")
        if browser_sha256:
            console.print(f"Browser SHA-256: {browser_sha256}")


@app.command()
def status(
    worker: str = typer.Option(_default_worker_url(), help="Worker base URL"),
    json_out: bool = typer.Option(False, "--json", help="Output pure JSON"),
    deep: bool = typer.Option(
        False, "--deep", help="Probe /health?deep=1 and include deep checks"
    ),
    metrics: bool = typer.Option(False, "--metrics", help="Fetch /metrics and show a small summary"),
) -> None:
    key_path = key_file()
    if not key_path.exists():
        raise typer.Exit(code=2)

    key = load_key(key_path)

    import httpx

    worker_base = worker.rstrip("/")
    try:
        health_path = "/health?deep=1" if deep else "/health"
        resp = httpx.get(f"{worker_base}{health_path}", timeout=5.0)
        resp.raise_for_status()
        health = resp.json()
    except Exception as e:
        health = {"ok": False, "error": str(e)}

    metrics_summary: dict[str, object] | None = None
    if metrics:
        from .prom_metrics import histogram_quantile, parse_prometheus_text, sum_values

        try:
            m = httpx.get(f"{worker_base}/metrics", timeout=5.0)
            m.raise_for_status()
            samples = parse_prometheus_text(m.text)

            requests_total = sum_values(samples, "clawmesh_requests_total")
            peers_count = sum_values(samples, "clawmesh_peers_count")
            pending_pairs = sum_values(samples, "clawmesh_pending_pairs_count")
            evidence_files = sum_values(samples, "clawmesh_evidence_files_total")
            audit_entries = sum_values(samples, "clawmesh_audit_entries_on_disk_total")

            jobs_completed = sum_values(
                samples, "clawmesh_job_duration_seconds_count", labels={"status": "completed"}
            )
            jobs_failed = sum_values(
                samples, "clawmesh_job_duration_seconds_count", labels={"status": "failed"}
            )
            jobs_timeout = sum_values(
                samples, "clawmesh_job_duration_seconds_count", labels={"status": "timeout"}
            )
            webhooks_ok = sum_values(
                samples, "clawmesh_webhook_deliveries_total", labels={"success": "true"}
            )
            webhooks_fail = sum_values(
                samples, "clawmesh_webhook_deliveries_total", labels={"success": "false"}
            )

            req_p99 = histogram_quantile(
                samples, "clawmesh_request_duration_seconds_bucket", 0.99
            )
            job_p99 = histogram_quantile(
                samples,
                "clawmesh_job_duration_seconds_bucket",
                0.99,
                labels={"status": "completed"},
            )

            metrics_summary = {
                "ok": True,
                "requests_total": requests_total,
                "jobs_completed": jobs_completed,
                "jobs_failed": jobs_failed,
                "jobs_timeout": jobs_timeout,
                "peers_count": peers_count,
                "pending_pairs_count": pending_pairs,
                "evidence_files_total": evidence_files,
                "audit_entries_on_disk_total": audit_entries,
                "webhook_deliveries_ok": webhooks_ok,
                "webhook_deliveries_failed": webhooks_fail,
                "request_duration_p99_seconds": req_p99,
                "job_duration_p99_seconds": job_p99,
            }
        except Exception as e:
            metrics_summary = {"ok": False, "error": str(e)}

    from .peers import load_peers

    peers = load_peers(peers_file())

    def probe(url: str) -> dict[str, object]:
        if not url:
            return {"online": False, "error": "missing peer url"}
        try:
            health_path = "/health?deep=1" if deep else "/health"
            r = httpx.get(f"{url.rstrip('/')}{health_path}", timeout=3.0)
            r.raise_for_status()
            return {"online": True, "health": r.json()}
        except Exception as e:
            return {"online": False, "error": str(e)}

    probe_targets: list[tuple[str, object, str]] = []
    for fp, ent in sorted(peers.items()):
        url = (ent.url or ent.last_seen_url or "").rstrip("/")
        probe_targets.append((fp, ent, url))

    results: dict[str, dict[str, object]] = {}
    with ThreadPoolExecutor(max_workers=min(16, max(1, len(probe_targets)))) as ex:
        futs = {ex.submit(probe, url): fp for fp, _ent, url in probe_targets}
        for fut in as_completed(futs):
            fp = futs[fut]
            try:
                results[fp] = fut.result()
            except Exception as e:
                results[fp] = {"online": False, "error": str(e)}

    out_peers: list[dict[str, object]] = []
    for fp, ent, url in probe_targets:
        res = results.get(fp) or {"online": False, "error": "probe missing"}
        health_peer = res.get("health") if isinstance(res.get("health"), dict) else None
        out_peers.append(
            {
                "fingerprint": fp,
                "name": ent.name,
                "added_at": ent.added_at,
                "url": ent.url,
                "last_seen_url": ent.last_seen_url,
                "probe_url": url or None,
                "online": bool(res.get("online")),
                "health": health_peer,
                "error": res.get("error"),
                "public_key": ent.public_key,
            }
        )

    out = {
        "worker": worker_base,
        "health": health,
        "metrics": metrics_summary,
        "this_fingerprint": key.fingerprint,
        "peers": out_peers,
    }

    if json_out:
        _print_json(out)
        return

    console.print(
        "Worker "
        f"ok={health.get('ok')} "
        f"version={health.get('version')} "
        f"executor={health.get('executor')} "
        f"layer_c_enabled={health.get('layer_c_enabled')} "
        f"bind={health.get('bind')} "
        f"tls={health.get('tls_enabled')} "
        f"mtls={health.get('mtls_enabled')}"
    )
    if metrics and metrics_summary is not None:
        if metrics_summary.get("ok") is True:
            req_p99 = metrics_summary.get("request_duration_p99_seconds")
            job_p99 = metrics_summary.get("job_duration_p99_seconds")
            console.print(
                "Metrics "
                f"requests_total={metrics_summary.get('requests_total')} "
                f"jobs_completed={metrics_summary.get('jobs_completed')} "
                f"jobs_failed={metrics_summary.get('jobs_failed')} "
                f"webhooks_ok={metrics_summary.get('webhook_deliveries_ok')} "
                f"webhooks_failed={metrics_summary.get('webhook_deliveries_failed')}"
            )
            if isinstance(req_p99, (int, float)):
                console.print(f"Request p99: {req_p99:.3f}s")
            if isinstance(job_p99, (int, float)):
                console.print(f"Job p99 (completed): {job_p99:.3f}s")
        else:
            console.print(f"[red]metrics fetch failed[/red] {metrics_summary.get('error')}")
    if deep and isinstance(health, dict) and isinstance(health.get("checks"), list):
        failed: list[str] = []
        for c in health.get("checks") or []:
            if not isinstance(c, dict):
                continue
            name = str(c.get("name") or "")
            ok = bool(c.get("ok"))
            msg = str(c.get("message") or "")
            if name and not ok:
                failed.append(f"{name}: {msg or 'failed'}")
        if failed:
            console.print("[red]Deep health checks failed[/red]")
            for line in failed:
                console.print(f"- {line}")
        else:
            console.print("[green]Deep health checks OK[/green]")
    console.print(f"This device fingerprint: {key.fingerprint}")

    table = Table(title="Paired devices (probed)", show_header=True, header_style="bold")
    table.add_column("Fingerprint")
    table.add_column("Name")
    table.add_column("URL")
    table.add_column("Online")
    table.add_column("Version")
    table.add_column("Executor")
    table.add_column("TLS")
    if deep:
        table.add_column("Checks")

    def _format_checks(h: dict[str, object]) -> str:
        raw = h.get("checks")
        if not isinstance(raw, list):
            return ""
        parts: list[str] = []
        for c in raw:
            if not isinstance(c, dict):
                continue
            name = str(c.get("name") or "")
            ok = bool(c.get("ok"))
            if name:
                parts.append(f"{name}={'ok' if ok else 'fail'}")
        return ", ".join(parts)

    for p in out_peers:
        online = "[green]yes[/green]" if p.get("online") else "[red]no[/red]"
        h = p.get("health") or {}
        if not isinstance(h, dict):
            h = {}
        row = [
            str(p.get("fingerprint") or ""),
            str(p.get("name") or ""),
            str(p.get("probe_url") or ""),
            online,
            str(h.get("version") or ""),
            str(h.get("executor") or ""),
            str(h.get("tls_enabled") or ""),
        ]
        if deep:
            row.append(_format_checks(h))
        table.add_row(*row)

    console.print(table)


@app.command("rotate-key")
@app.command("key-rotate")
def key_rotate(
    peer: list[str] = typer.Option(
        [],
        "--peer",
        help="Peer worker base URL(s). If omitted, uses any stored peer URLs from peers.yml.",
    ),
    assume_yes: bool = typer.Option(False, "--yes", help="Do not prompt before switching keys"),
) -> None:
    key_path = key_file()
    pub_path = public_key_file()
    if not key_path.exists():
        console.print("Run `clawmesh init` first")
        raise typer.Exit(code=2)

    old_key = load_key(key_path)

    from .peers import load_peers

    urls: set[str] = {p.rstrip("/") for p in peer if p.strip()}
    for ent in load_peers(peers_file()).values():
        if ent.url:
            urls.add(ent.url.rstrip("/"))

    if not urls:
        console.print("No peer URLs found. Pass --peer http://<ip>:9340 or pair with a URL first.")
        raise typer.Exit(code=2)

    home = key_path.parent
    tmp_key = home.joinpath("key.rotate.tmp.json")
    tmp_pub = home.joinpath("key.rotate.tmp.pub")
    if tmp_key.exists():
        tmp_key.unlink()
    if tmp_pub.exists():
        tmp_pub.unlink()

    new_key = generate_keypair(tmp_key, tmp_pub)

    console.print("Key rotation prepared")
    console.print(f"Old fingerprint: {old_key.fingerprint}")
    console.print(f"New fingerprint: {new_key.fingerprint}")
    console.print(f"Peers to notify: {len(urls)}")

    if not assume_yes and not typer.confirm("Proceed to update all peers and switch local key?"):
        tmp_key.unlink(missing_ok=True)
        tmp_pub.unlink(missing_ok=True)
        raise typer.Exit(code=1)

    # Preflight: ensure all peers are reachable before applying any changes.
    import httpx

    for url in sorted(urls):
        try:
            resp = httpx.get(f"{url}/health", timeout=5.0)
            resp.raise_for_status()
        except Exception as e:
            console.print(f"Peer not reachable: {url} ({e})")
            tmp_key.unlink(missing_ok=True)
            tmp_pub.unlink(missing_ok=True)
            raise typer.Exit(code=1)

    # Apply updates.
    for url in sorted(urls):
        client = ClawMeshHttpClient(url, old_key)
        try:
            resp = client.post_json("/key/rotate", {"new_public_key": new_key.public_key_hex})
        finally:
            client.close()

        if not isinstance(resp, dict):
            console.print(f"Peer returned invalid response: {url}")
            raise typer.Exit(code=1)
        if str(resp.get("old_fingerprint")) != old_key.fingerprint:
            console.print(f"Peer reported unexpected old_fingerprint: {url}")
            raise typer.Exit(code=1)
        if str(resp.get("new_fingerprint")) != new_key.fingerprint:
            console.print(f"Peer reported unexpected new_fingerprint: {url}")
            raise typer.Exit(code=1)

    # Atomically switch local key files.
    backup_ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    key_backup = home.joinpath(f"key.json.bak.{backup_ts}")
    pub_backup = home.joinpath(f"key.pub.bak.{backup_ts}")

    if key_path.exists():
        key_path.replace(key_backup)
    if pub_path.exists():
        pub_path.replace(pub_backup)

    tmp_key.replace(key_path)
    tmp_pub.replace(pub_path)

    console.print("Key rotation complete")
    console.print(f"New fingerprint: {new_key.fingerprint}")
    console.print("Restart the clawmesh worker on this device to load the new key.")


@app.command()
def pair(
    peer: Optional[str] = typer.Option(
        None, help="Peer worker base URL, e.g. http://100.64.0.2:9340"
    ),
    name: Optional[str] = typer.Option(None, help="Local name for the peer"),
    challenge_secret: Optional[str] = typer.Option(
        None,
        "--challenge-secret",
        help="Shared pairing secret (worker config pair_challenge_secret). Can also be set via CLAWMESH_PAIR_CHALLENGE_SECRET.",
    ),
    qr: bool = typer.Option(
        False, "--qr", help="Print a pairing QR payload for this device (Device A)"
    ),
    url: Optional[str] = typer.Option(
        None,
        "--url",
        help="Worker URL to embed in QR payload (required with --qr), e.g. http://100.64.0.2:9340",
    ),
    from_qr: Optional[str] = typer.Option(
        None,
        "--from-qr",
        help="Pair using a QR payload JSON string (or @file.json). Verifies peer fingerprint/key.",
    ),
) -> None:
    key_path = key_file()
    if not key_path.exists():
        console.print("Run `clawmesh init` first")
        raise typer.Exit(code=2)

    key = load_key(key_path)

    if qr:
        if not url:
            console.print("--qr requires --url (the worker URL to share with the other device)")
            raise typer.Exit(code=2)
        payload = {
            "url": url.rstrip("/"),
            "public_key": key.public_key_hex,
            "fingerprint": key.fingerprint,
            "name": socket.gethostname(),
        }
        raw = json.dumps(payload, separators=(",", ":"), ensure_ascii=False)
        console.print("Pairing QR payload (copy/paste safe):")
        console.print(raw)
        try:
            import qrcode  # type: ignore[import-not-found]
        except ModuleNotFoundError:
            console.print("Install QR support: `pip install -e 'cli[qr]'`")
            return
        qr_code = qrcode.QRCode(error_correction=qrcode.constants.ERROR_CORRECT_M, border=1)
        qr_code.add_data(raw)
        qr_code.make(fit=True)
        console.print("\nScan this QR with the other device:")
        qr_code.print_ascii(invert=True)
        return

    expected_peer_fp: str | None = None
    expected_peer_pub: str | None = None
    peer_base = ""
    peer_name_hint: str | None = None

    if from_qr:
        raw = from_qr.strip()
        if raw.startswith("@"):
            raw = Path(raw[1:]).expanduser().read_text(encoding="utf-8")
        elif Path(raw).expanduser().exists():
            raw = Path(raw).expanduser().read_text(encoding="utf-8")
        payload = json.loads(raw)
        if not isinstance(payload, dict):
            console.print("Invalid QR payload (expected a JSON object)")
            raise typer.Exit(code=2)
        peer_base = str(payload.get("url") or "").rstrip("/")
        expected_peer_fp = str(payload.get("fingerprint") or "") or None
        expected_peer_pub = str(payload.get("public_key") or "") or None
        peer_name_hint = str(payload.get("name") or "") or None

        if not peer_base:
            console.print("Invalid QR payload: missing url")
            raise typer.Exit(code=2)
        if expected_peer_fp and len(expected_peer_fp) < 8:
            console.print("Invalid QR payload: fingerprint too short")
            raise typer.Exit(code=2)
        if expected_peer_pub and len(expected_peer_pub) < 64:
            console.print("Invalid QR payload: public_key too short")
            raise typer.Exit(code=2)
    else:
        if not peer:
            console.print("Missing --peer. Usage: clawmesh pair --peer http://<ip>:9340")
            raise typer.Exit(code=2)
        peer_base = peer.rstrip("/")

    import httpx

    pair_req = {
        "device_name": socket.gethostname(),
        "public_key": key.public_key_hex,
    }
    resp = httpx.post(f"{peer_base}/pair", json=pair_req, timeout=10.0)
    resp.raise_for_status()
    data = resp.json()

    their_fp_expected = data.get("their_fingerprint")
    if their_fp_expected != key.fingerprint:
        console.print("Fingerprint mismatch in pair response; refusing")
        raise typer.Exit(code=1)

    if expected_peer_fp and str(data.get("our_fingerprint") or "") != expected_peer_fp:
        console.print("Peer fingerprint mismatch vs QR payload; refusing")
        console.print(f"expected: {expected_peer_fp}")
        console.print(f"got:      {data.get('our_fingerprint')}")
        raise typer.Exit(code=1)
    if expected_peer_pub and str(data.get("our_public_key") or "") != expected_peer_pub:
        console.print("Peer public_key mismatch vs QR payload; refusing")
        raise typer.Exit(code=1)

    peer_fp = str(data["our_fingerprint"])
    peer_pub = str(data["our_public_key"])
    peer_name = name or peer_name_hint or str(data.get("our_device_name") or peer_fp)

    console.print("Pairing handshake received")
    console.print(f"Peer fingerprint: {peer_fp}")
    console.print(f"Your fingerprint: {key.fingerprint}")

    if not typer.confirm("Confirm pairing?"):
        raise typer.Exit(code=1)

    pair_challenge = str(data.get("pair_challenge") or "").strip()
    confirm_body: dict[str, object]
    if pair_challenge:
        secret = (challenge_secret or os.environ.get("CLAWMESH_PAIR_CHALLENGE_SECRET") or "").strip()
        if not secret:
            console.print("This worker requires a pairing challenge secret.")
            console.print("Provide --challenge-secret or set CLAWMESH_PAIR_CHALLENGE_SECRET.")
            raise typer.Exit(code=2)
        import base64
        import hashlib
        import hmac

        msg = f"{pair_challenge}|{key.fingerprint}".encode("utf-8")
        digest = hmac.new(secret.encode("utf-8"), msg, hashlib.sha256).digest()
        confirm_body = {
            "device_name": socket.gethostname(),
            "public_key": key.public_key_hex,
            "pair_challenge": pair_challenge,
            "pair_challenge_hmac_b64": base64.b64encode(digest).decode("ascii"),
        }
    else:
        confirm_body = {}

    client = ClawMeshHttpClient(peer_base, key)
    try:
        _ = client.post_json("/pair/confirm", confirm_body)
    finally:
        client.close()

    upsert_peer(
        peers_file(),
        peer_fp,
        new_peer(peer_name, peer_pub, url=peer_base),
        key=key,
    )
    console.print("Paired successfully")


@app.command()
def job(
    job_file: Path = typer.Argument(..., exists=True, dir_okay=False),
    worker: str = typer.Option(_default_worker_url(), help="Worker base URL"),
    workers: Optional[str] = typer.Option(
        None,
        "--workers",
        help="Comma-separated worker base URLs to run in parallel, e.g. http://a:9340,http://b:9340",
    ),
    group: list[str] = typer.Option(
        [],
        "--group",
        help="Peer group name(s) from peers.yml (expands to peer URLs). Can be repeated.",
    ),
    var: list[str] = typer.Option(
        [],
        "--var",
        help="Job template variable override (key=value). Can be repeated.",
    ),
    dry_run: bool = typer.Option(False, "--dry-run", help="Plan only; never auto-commit or execute"),
    aggregate: bool = typer.Option(
        False,
        "--aggregate",
        help="Aggregate multi-worker results into a single summary table/JSON",
    ),
    json_out: bool = typer.Option(False, "--json", help="Output pure JSON"),
    stream: bool = typer.Option(
        False,
        "--stream",
        help="Stream step progress from /job/<id>/stream while committing (single worker only)",
    ),
    watch: Optional[int] = typer.Option(
        None,
        "--watch",
        help="Repeat execution every N seconds (Layer A only). Ctrl-C to stop.",
    ),
) -> None:
    key_path = key_file()
    if not key_path.exists():
        console.print("Run `clawmesh init` first")
        raise typer.Exit(code=2)
    key = load_key(key_path)

    vars_override: dict[str, str] = {}
    for raw in var:
        if "=" not in raw:
            console.print(f"invalid --var (expected key=value): {raw!r}")
            raise typer.Exit(code=2)
        k, v = raw.split("=", 1)
        k = k.strip()
        if not k:
            console.print(f"invalid --var (empty key): {raw!r}")
            raise typer.Exit(code=2)
        vars_override[k] = v

    spec = load_job(job_file, vars_override=vars_override)
    body = to_plan_request(spec)

    if group and workers:
        console.print("--group cannot be combined with --workers (use one or the other)")
        raise typer.Exit(code=2)

    worker_urls: list[str] = []
    if workers:
        for raw in workers.split(","):
            u = raw.strip().rstrip("/")
            if u:
                worker_urls.append(u)
    elif group:
        from .peers import load_peers

        gset: set[str] = set()
        for g in group:
            try:
                gset.add(_validate_group_name(g))
            except Exception as e:
                console.print(str(e))
                raise typer.Exit(code=2)
        peers = load_peers(peers_file())
        for _fp, ent in sorted(peers.items()):
            if not (set(ent.groups) & gset):
                continue
            url = (ent.url or ent.last_seen_url or "").rstrip("/")
            if url:
                worker_urls.append(url)
        if not worker_urls:
            console.print(f"no peers found for group(s): {sorted(gset)}")
            raise typer.Exit(code=2)
    else:
        worker_urls = [worker.rstrip("/")]

    # Deduplicate while preserving order.
    seen: set[str] = set()
    worker_urls = [u for u in worker_urls if not (u in seen or seen.add(u))]

    if watch is not None and len(worker_urls) != 1:
        console.print("--watch only supports a single worker; omit --workers")
        raise typer.Exit(code=2)
    if stream and len(worker_urls) != 1:
        console.print("--stream only supports a single worker; omit --workers")
        raise typer.Exit(code=2)
    if stream and watch is not None:
        console.print("--stream cannot be combined with --watch")
        raise typer.Exit(code=2)
    if stream and dry_run:
        console.print("--stream cannot be combined with --dry-run")
        raise typer.Exit(code=2)

    if watch is not None:
        if watch < 1:
            console.print("--watch must be >= 1 seconds")
            raise typer.Exit(code=2)
        if dry_run:
            console.print("--watch cannot be combined with --dry-run")
            raise typer.Exit(code=2)

        console.print(f"Watch mode: running every {watch}s (Layer A only). Press Ctrl-C to stop.")
        client = ClawMeshHttpClient(worker_urls[0], key)
        job_ids: list[str] = []
        try:
            while True:
                plan = client.post_json("/job/plan", body)
                commit_required = bool(plan.get("commit_required"))
                if commit_required:
                    console.print("Watch mode refused: job requires commit (Layer B/C detected).")
                    raise typer.Exit(code=2)
                immediate = plan.get("immediate") or {}
                if isinstance(immediate, dict):
                    ent = JobCacheEntry.from_job_result(immediate, worker=worker_urls[0])
                    if ent is not None:
                        try:
                            append_job_cache_entry(ent)
                        except Exception:
                            pass
                job_id = str(immediate.get("job_id") or "")
                if job_id:
                    job_ids.append(job_id)
                    console.print(job_id)
                else:
                    console.print_json(data=plan)
                time.sleep(watch)
        except KeyboardInterrupt:
            pass
        finally:
            client.close()

        if job_ids:
            console.print(f"Stopped. Completed runs: {len(job_ids)}")
        return

    if len(worker_urls) > 1:
        plan_path = "/job/plan?dry_run=1" if dry_run else "/job/plan"

        def do_plan(url: str) -> dict[str, object]:
            started = time.perf_counter()
            client = ClawMeshHttpClient(url, key)
            try:
                plan = client.post_json(plan_path, body)
                return {
                    "ok": True,
                    "plan": plan,
                    "duration_ms": int((time.perf_counter() - started) * 1000),
                }
            except Exception as e:
                return {
                    "ok": False,
                    "error": str(e),
                    "duration_ms": int((time.perf_counter() - started) * 1000),
                }
            finally:
                client.close()

        plans: dict[str, dict[str, object]] = {}
        with ThreadPoolExecutor(max_workers=min(16, len(worker_urls))) as ex:
            futs = {ex.submit(do_plan, url): url for url in worker_urls}
            for fut in as_completed(futs):
                url = futs[fut]
                try:
                    plans[url] = fut.result()
                except Exception as e:
                    plans[url] = {"ok": False, "error": str(e)}

        if dry_run:
            out = {"ok": True, "dry_run": True, "workers": []}
            for url in worker_urls:
                res = plans.get(url) or {}
                if not res.get("ok"):
                    out["workers"].append(
                        {
                            "worker": url,
                            "ok": False,
                            "error": res.get("error"),
                            "duration_ms": res.get("duration_ms"),
                        }
                    )
                    continue
                out["workers"].append(
                    {
                        "worker": url,
                        "ok": True,
                        "plan": res.get("plan"),
                        "duration_ms": res.get("duration_ms"),
                    }
                )

            if json_out:
                _print_json(out)
                return

            console.print(f"Dry-run mode: created plans on {len(worker_urls)} workers")
            for url in worker_urls:
                res = plans.get(url) or {}
                if not res.get("ok"):
                    console.print(f"[red]plan failed[/red] worker={url} err={res.get('error')}")
                    continue
                console.print(f"worker={url}")
                console.print_json(data=res.get("plan"))
            return

        # Phase 1: show plan summaries and collect commit-required workers.
        commit_targets: list[tuple[str, dict[str, object]]] = []
        immediate_results: dict[str, object] = {}

        for url in worker_urls:
            res = plans.get(url) or {}
            if not res.get("ok"):
                console.print(f"[red]plan failed[/red] worker={url} err={res.get('error')}")
                continue
            plan = res.get("plan")
            if not isinstance(plan, dict):
                console.print(f"[red]plan failed[/red] worker={url} err=invalid response")
                continue
            console.print(f"worker={url} target_domain={plan.get('target_domain')} layers={plan.get('layers_required')}")

            if not bool(plan.get("commit_required")):
                immediate_results[url] = plan.get("immediate")
            else:
                commit_targets.append((url, plan))

        if immediate_results:
            if not aggregate:
                console.print("Immediate results (Layer A only):")
            for url in worker_urls:
                if url not in immediate_results:
                    continue
                data = immediate_results[url]
                if not aggregate:
                    console.print(f"worker={url}")
                    console.print_json(data=data)
                if isinstance(data, dict):
                    ent = JobCacheEntry.from_job_result(data, worker=url)
                    if ent is not None:
                        try:
                            append_job_cache_entry(ent)
                        except Exception:
                            pass

        if not commit_targets:
            if aggregate:
                rows = _compute_aggregate_job_rows(worker_urls, plans, commits=None)
                if json_out:
                    _print_json({"ok": True, "aggregate": True, "workers": rows})
                    return
                _print_aggregate_job_table(rows)
            return

        console.print(f"Commit required on {len(commit_targets)}/{len(worker_urls)} workers")
        if not typer.confirm("Commit these plans?"):
            raise typer.Exit(code=1)

        def do_commit(url: str, plan: dict[str, object]) -> dict[str, object]:
            started = time.perf_counter()
            client = ClawMeshHttpClient(url, key)
            try:
                result = client.post_json(
                    "/job/commit",
                    {"plan_id": plan.get("plan_id"), "plan_hash": plan.get("plan_hash")},
                )
                return {
                    "ok": True,
                    "result": result,
                    "duration_ms": int((time.perf_counter() - started) * 1000),
                }
            except Exception as e:
                return {
                    "ok": False,
                    "error": str(e),
                    "duration_ms": int((time.perf_counter() - started) * 1000),
                }
            finally:
                client.close()

        commits: dict[str, dict[str, object]] = {}
        with ThreadPoolExecutor(max_workers=min(16, len(commit_targets))) as ex:
            futs = {ex.submit(do_commit, url, plan): url for url, plan in commit_targets}
            for fut in as_completed(futs):
                url = futs[fut]
                try:
                    commits[url] = fut.result()
                except Exception as e:
                    commits[url] = {"ok": False, "error": str(e)}

        console.print("Job results:")
        for url in worker_urls:
            res = commits.get(url)
            if not res:
                continue
            if not res.get("ok"):
                console.print(f"[red]commit failed[/red] worker={url} err={res.get('error')}")
                continue
            result = res.get("result")
            if not aggregate:
                console.print(f"worker={url}")
                console.print_json(data=result)
            if isinstance(result, dict):
                ent = JobCacheEntry.from_job_result(result, worker=url)
                if ent is not None:
                    try:
                        append_job_cache_entry(ent)
                    except Exception:
                        pass

        if aggregate:
            aggregate_rows = _compute_aggregate_job_rows(worker_urls, plans, commits=commits)
            if json_out:
                _print_json({"ok": True, "aggregate": True, "workers": aggregate_rows})
                return
            _print_aggregate_job_table(aggregate_rows)
        return

    # Single-worker flow (backwards compatible).
    client = ClawMeshHttpClient(worker_urls[0], key)
    try:
        path = "/job/plan?dry_run=1" if dry_run else "/job/plan"
        plan = client.post_json(path, body)

        console.print(f"Target domain: {plan.get('target_domain')}")
        console.print(f"Layers required: {plan.get('layers_required')}")
        if dry_run:
            console.print("Dry-run mode: plan created; not committing")
            console.print_json(data=plan)
            return

        commit_required = bool(plan.get("commit_required"))
        if not commit_required:
            console.print("Executed immediately (Layer A only)")
            immediate = plan.get("immediate")
            console.print_json(data=immediate)
            if isinstance(immediate, dict):
                ent = JobCacheEntry.from_job_result(immediate, worker=worker_urls[0])
                if ent is not None:
                    try:
                        append_job_cache_entry(ent)
                    except Exception:
                        pass
            return

        console.print("Commit required (Layer B/C detected)")
        if not typer.confirm("Commit this plan?"):
            raise typer.Exit(code=1)

        if stream:
            job_id = str(plan.get("job_id") or "").strip()
            if not job_id:
                console.print("Worker did not return job_id; cannot stream")
                raise typer.Exit(code=1)

            stream_client = ClawMeshHttpClient(worker_urls[0], key)
            commit_client = ClawMeshHttpClient(worker_urls[0], key)
            try:
                with stream_client.signed_stream("GET", f"/job/{job_id}/stream") as resp:
                    resp.raise_for_status()

                    def do_commit() -> object:
                        return commit_client.post_json(
                            "/job/commit",
                            {"plan_id": plan["plan_id"], "plan_hash": plan["plan_hash"]},
                        )

                    with ThreadPoolExecutor(max_workers=1) as ex:
                        fut = ex.submit(do_commit)
                        for ev in iter_sse_json(resp):
                            if not isinstance(ev, dict):
                                continue
                            typ = str(ev.get("type") or "")
                            if typ == "step":
                                seq = ev.get("seq")
                                ok = bool(ev.get("ok"))
                                summary = str(ev.get("summary") or "")
                                mark = "[green]✓[/green]" if ok else "[red]✗[/red]"
                                console.print(f"{mark} step seq={seq} {summary}")
                                continue
                            if typ == "done":
                                console.print("[green]job done[/green]")
                                break
                            if typ == "error":
                                console.print(
                                    f"[red]stream error[/red] code={ev.get('error_code')} msg={ev.get('message')}"
                                )
                                break
                        result = fut.result()
            finally:
                stream_client.close()
                commit_client.close()

            console.print("Job result:")
            console.print_json(data=result)
            if isinstance(result, dict):
                ent = JobCacheEntry.from_job_result(result, worker=worker_urls[0])
                if ent is not None:
                    try:
                        append_job_cache_entry(ent)
                    except Exception:
                        pass
        else:
            result = client.post_json(
                "/job/commit",
                {"plan_id": plan["plan_id"], "plan_hash": plan["plan_hash"]},
            )

            console.print("Job result:")
            console.print_json(data=result)
            if isinstance(result, dict):
                ent = JobCacheEntry.from_job_result(result, worker=worker_urls[0])
                if ent is not None:
                    try:
                        append_job_cache_entry(ent)
                    except Exception:
                        pass
    finally:
        client.close()


@app.command()
def validate(
    job_file: Path = typer.Argument(..., exists=True, dir_okay=False, help="Job YAML file"),
    var: list[str] = typer.Option(
        [],
        "--var",
        help="Job template variable override (key=value). Can be repeated.",
    ),
    json_out: bool = typer.Option(False, "--json", help="Output pure JSON"),
) -> None:
    """
    Offline validation for a job YAML.

    This command does not contact any worker. It validates:
    - supported action types and required parameters
    - template variable references ({{ var }}) and ${ENV_VAR} exact substitutions
    - whitelist structure and domain formats
    """
    vars_override: dict[str, str] = {}
    for raw in var:
        if "=" not in raw:
            console.print(f"invalid --var (expected key=value): {raw!r}")
            raise typer.Exit(code=2)
        k, v = raw.split("=", 1)
        k = k.strip()
        if not k:
            console.print(f"invalid --var (empty key): {raw!r}")
            raise typer.Exit(code=2)
        vars_override[k] = v

    try:
        spec = load_job(job_file, vars_override=vars_override)
        body = to_plan_request(spec)
    except Exception as e:
        if json_out:
            _print_json({"ok": False, "error": str(e)})
        else:
            console.print("[red]Invalid job YAML[/red]")
            console.print(str(e))
        raise typer.Exit(code=1)

    if json_out:
        _print_json(
            {
                "ok": True,
                "job": {
                    "name": spec.name,
                    "target_url": spec.target_url,
                    "continue_on_error": spec.continue_on_error,
                    "whitelist_domains": spec.whitelist_domains,
                    "steps": [s.__dict__ for s in spec.steps],
                },
                "plan_request": body,
            }
        )
        return

    console.print("[green]OK[/green] job YAML is valid")
    console.print(f"name={spec.name}")
    console.print(f"target_url={spec.target_url}")
    console.print(f"steps={len(spec.steps)} continue_on_error={spec.continue_on_error}")


@job_cache_app.command("list")
def job_cache_list(
    limit: int = typer.Option(50, help="Max entries to display (newest first)"),
    json_out: bool = typer.Option(False, "--json", help="Output pure JSON"),
) -> None:
    if limit < 1 or limit > 10_000:
        console.print("--limit must be between 1 and 10000")
        raise typer.Exit(code=2)

    entries = read_last_entries(job_cache_file(), limit=limit)
    # Newest first.
    entries = list(reversed(entries))

    if json_out:
        _print_json({"ok": True, "entries": entries})
        return

    if not entries:
        console.print("job cache is empty")
        return

    t = Table(title="Job Cache", show_lines=False)
    t.add_column("timestamp", overflow="fold")
    t.add_column("job_id", overflow="fold")
    t.add_column("status")
    t.add_column("evidence_head_hash", overflow="fold")
    t.add_column("worker", overflow="fold")

    for e in entries:
        if not isinstance(e, dict):
            continue
        t.add_row(
            str(e.get("timestamp") or ""),
            str(e.get("job_id") or ""),
            str(e.get("status") or ""),
            str(e.get("evidence_head_hash") or ""),
            str(e.get("worker") or ""),
        )

    console.print(t)


@job_cache_app.command("show")
def job_cache_show(
    job_id: str = typer.Argument(..., help="Job id to look up"),
    json_out: bool = typer.Option(False, "--json", help="Output pure JSON"),
) -> None:
    rec = find_latest_by_job_id(job_cache_file(), job_id=job_id)
    if rec is None:
        if json_out:
            _print_json({"ok": False, "error": "job not found", "job_id": job_id})
        else:
            console.print("job not found")
        raise typer.Exit(code=1)

    if json_out:
        _print_json({"ok": True, "entry": rec})
        return

    console.print_json(data=rec)


@job_cache_app.command("verify")
def job_cache_verify(
    job_id: str = typer.Argument(..., help="Job id to verify"),
    worker: str | None = typer.Option(
        None,
        help="Worker base URL (defaults to cached worker, else http://127.0.0.1:9340)",
    ),
    json_out: bool = typer.Option(False, "--json", help="Output pure JSON"),
) -> None:
    """
    Verify a cached job result against the worker evidence chain.

    This fetches `/job/<id>/evidence` and verifies:
    - evidence hash chain integrity
    - evidence signatures using the worker public key from `/devices`
    - the evidence head hash matches the cached `evidence_head_hash` (when present)
    """
    rec = find_latest_by_job_id(job_cache_file(), job_id=job_id)
    if rec is None:
        if json_out:
            _print_json({"ok": False, "error": "job not found", "job_id": job_id})
        else:
            console.print("job not found")
        raise typer.Exit(code=1)

    worker_url = worker or str(rec.get("worker") or "").strip() or _default_worker_url()
    key_path = key_file()
    if not key_path.exists():
        console.print("Run `clawmesh init` first")
        raise typer.Exit(code=2)
    key = load_key(key_path)

    client = ClawMeshHttpClient(worker_url.rstrip("/"), key)
    try:
        records = client.get_json(f"/job/{job_id}/evidence")
        devices = client.get_json("/devices")
    finally:
        client.close()

    worker_pub = str(devices.get("self_public_key") or "")
    if not worker_pub:
        console.print("missing self_public_key in /devices response")
        raise typer.Exit(code=1)

    errors = verify_evidence_records(records, worker_public_key_hex=worker_pub)

    computed_head = "sha256:"
    if isinstance(records, list) and records:
        last = records[-1]
        if isinstance(last, dict):
            computed_head = str(last.get("hash") or computed_head)

    expected_head = rec.get("evidence_head_hash")
    if expected_head:
        expected = str(expected_head)
        if expected != computed_head:
            errors.append(
                f"evidence head hash mismatch: cache={expected!r} worker={computed_head!r}"
            )

    ok = len(errors) == 0
    if json_out:
        _print_json(
            {
                "ok": ok,
                "job_id": job_id,
                "worker": worker_url,
                "cached": rec,
                "evidence_head_hash": computed_head,
                "verified": ok,
                "errors": errors,
            }
        )
        if not ok:
            raise typer.Exit(code=1)
        return

    if ok:
        console.print("[green]OK[/green] cache entry matches worker evidence")
        console.print(f"job_id={job_id} evidence_head_hash={computed_head}")
        return

    console.print("[red]FAILED[/red] cache verification failed")
    for e in errors:
        console.print(f"- {e}")
    raise typer.Exit(code=1)


@app.command()
def bench(
    worker: str = typer.Option(_default_worker_url(), help="Worker base URL"),
    url: str = typer.Option("https://example.com", help="Target URL for Snapshot"),
    n: int = typer.Option(20, help="Number of requests"),
    json_out: bool = typer.Option(False, "--json", help="Output pure JSON"),
) -> None:
    key_path = key_file()
    if not key_path.exists():
        console.print("Run `clawmesh init` first")
        raise typer.Exit(code=2)
    key = load_key(key_path)

    if n < 1 or n > 10_000:
        console.print("--n must be between 1 and 10000")
        raise typer.Exit(code=2)

    body = {
        "schema_version": 1,
        "target_url": url,
        "actions": [{"Open": {"url": url}}, "Snapshot"],
    }

    client = ClawMeshHttpClient(worker.rstrip("/"), key)
    latencies_ms: list[float] = []
    started = time.perf_counter()
    try:
        for _i in range(n):
            t0 = time.perf_counter()
            plan = client.post_json("/job/plan", body)
            dt = (time.perf_counter() - t0) * 1000.0
            latencies_ms.append(dt)
            if bool(plan.get("commit_required")):
                console.print("bench refused: job requires commit (Layer B/C detected)")
                raise typer.Exit(code=2)
    finally:
        client.close()

    total_s = time.perf_counter() - started
    lat_sorted = sorted(latencies_ms)

    def pct(p: float) -> float:
        if not lat_sorted:
            return 0.0
        idx = int((p * len(lat_sorted)) - 1)
        if idx < 0:
            idx = 0
        if idx >= len(lat_sorted):
            idx = len(lat_sorted) - 1
        return float(lat_sorted[idx])

    out = {
        "worker": worker.rstrip("/"),
        "url": url,
        "n": n,
        "total_seconds": total_s,
        "throughput_rps": (float(n) / total_s) if total_s > 0 else 0.0,
        "p50_ms": pct(0.50),
        "p95_ms": pct(0.95),
        "p99_ms": pct(0.99),
        "min_ms": float(lat_sorted[0]) if lat_sorted else 0.0,
        "max_ms": float(lat_sorted[-1]) if lat_sorted else 0.0,
    }

    if json_out:
        _print_json(out)
        return

    console.print(
        f"bench worker={out['worker']} n={n} total={out['total_seconds']:.3f}s "
        f"throughput={out['throughput_rps']:.2f} rps"
    )
    console.print(
        f"latency ms: p50={out['p50_ms']:.1f} p95={out['p95_ms']:.1f} p99={out['p99_ms']:.1f} "
        f"min={out['min_ms']:.1f} max={out['max_ms']:.1f}"
    )


@app.command()
def audit(
    worker: str = typer.Option(_default_worker_url(), help="Worker base URL"),
    limit: int = typer.Option(50, help="Number of entries"),
    json_out: bool = typer.Option(False, "--json", help="Output pure JSON"),
) -> None:
    key_path = key_file()
    if not key_path.exists():
        console.print("Run `clawmesh init` first")
        raise typer.Exit(code=2)
    key = load_key(key_path)

    client = ClawMeshHttpClient(worker, key)
    try:
        data = client.get_json(f"/audit?limit={limit}")
        devices = client.get_json("/devices")
    finally:
        client.close()

    if not isinstance(data, list):
        console.print("Worker returned invalid audit response")
        raise typer.Exit(code=1)

    worker_pub = ""
    if isinstance(devices, dict):
        worker_pub = str(devices.get("self_public_key") or "")
    if not worker_pub:
        console.print("Worker returned invalid devices response; cannot verify audit signatures")
        raise typer.Exit(code=1)

    errors = verify_audit_entries(data, worker_pub)
    if json_out:
        out = {
            "worker": worker.rstrip("/"),
            "verified": not bool(errors),
            "errors": errors,
            "entries": data,
        }
        _print_json(out)
        if errors:
            raise typer.Exit(code=1)
        return
    if errors:
        console.print("[red]Audit verification failed[/red]")
        for e in errors:
            console.print(f"- {e}")
        raise typer.Exit(code=1)
    console.print("[green]Audit tail verified[/green] (note: first entry is a tail slice)")

    table = Table(title="Audit tail", show_header=True, header_style="bold")
    table.add_column("Timestamp")
    table.add_column("Fingerprint")
    table.add_column("Method")
    table.add_column("Path")
    table.add_column("OK")
    table.add_column("Message")

    for ent in data:
        table.add_row(
            str(ent.get("timestamp", "")),
            str(ent.get("fingerprint") or ""),
            str(ent.get("method", "")),
            str(ent.get("path", "")),
            str(ent.get("ok", "")),
            str(ent.get("message", "")),
        )
    console.print(table)

@app.command("audit-log")
def audit_log(
    job_id: str = typer.Argument(..., help="Job ID, e.g. job_<uuid>"),
    worker: str = typer.Option(_default_worker_url(), help="Worker base URL"),
    verify_screenshots: bool = typer.Option(True, help="Verify screenshot blobs if referenced"),
    json_out: bool = typer.Option(False, "--json", help="Output pure JSON"),
) -> None:
    key_path = key_file()
    if not key_path.exists():
        console.print("Run `clawmesh init` first")
        raise typer.Exit(code=2)
    key = load_key(key_path)

    client = ClawMeshHttpClient(worker, key)
    try:
        records = client.get_json(f"/job/{job_id}/evidence")
        devices = client.get_json("/devices")

        if not isinstance(records, list):
            console.print("Worker returned invalid evidence response")
            raise typer.Exit(code=1)

        worker_pub = ""
        if isinstance(devices, dict):
            worker_pub = str(devices.get("self_public_key") or "")
        if not worker_pub:
            console.print("Worker returned invalid devices response; cannot verify signatures")
            raise typer.Exit(code=1)

        errors = verify_evidence_records(records, worker_public_key_hex=worker_pub)
        if json_out and errors:
            _print_json(
                {
                    "worker": worker.rstrip("/"),
                    "job_id": job_id,
                    "verified": False,
                    "errors": errors,
                    "records": records,
                    "screenshots_verified": False,
                }
            )
            raise typer.Exit(code=1)
        if errors:
            console.print("[red]Evidence verification failed[/red]")
            for e in errors:
                console.print(f"- {e}")
            raise typer.Exit(code=1)
        console.print("[green]Evidence chain verified[/green]")

        screenshots_verified = False
        if verify_screenshots:
            for r in records:
                action = r.get("action")
                if not isinstance(action, dict) or "Screenshot" not in action:
                    continue
                seq = int(r.get("seq", 0))
                expected = extract_sha256_from_summary(str(r.get("summary", "")))
                if not expected:
                    continue
                blob = client.get_bytes(f"/job/{job_id}/screenshot?seq={seq}")
                actual = sha256_prefixed(blob)
                if actual != expected:
                    if json_out:
                        _print_json(
                            {
                                "worker": worker.rstrip("/"),
                                "job_id": job_id,
                                "verified": False,
                                "errors": [
                                    f"screenshot hash mismatch seq={seq} expected={expected} got={actual}"
                                ],
                                "records": records,
                                "screenshots_verified": False,
                            }
                        )
                        raise typer.Exit(code=1)
                    console.print(
                        f"[red]Screenshot hash mismatch[/red] seq={seq} expected={expected} got={actual}"
                    )
                    raise typer.Exit(code=1)
            console.print("[green]Screenshot blobs verified[/green]")
            screenshots_verified = True

        if json_out:
            _print_json(
                {
                    "worker": worker.rstrip("/"),
                    "job_id": job_id,
                    "verified": True,
                    "errors": [],
                    "records": records,
                    "screenshots_verified": screenshots_verified,
                }
            )
            return

        table = Table(title=f"Evidence for {job_id}", show_header=True, header_style="bold")
        table.add_column("Seq", justify="right")
        table.add_column("OK")
        table.add_column("Action")
        table.add_column("Hash (prefix)")
        table.add_column("Prev (prefix)")

        for r in records:
            seq = str(r.get("seq", ""))
            ok = "✓" if r.get("ok") else "✗"
            action = r.get("action")
            action_str = str(action)
            h = str(r.get("hash") or "")
            prev = str(r.get("prev_hash") or "")
            table.add_row(
                seq, ok, action_str[:48], h[:18] + "…", (prev[:18] + "…") if prev else ""
            )

        console.print(table)
    finally:
        client.close()

@app.command("audit-export")
def audit_export(
    out: Path = typer.Option(..., "-o", "--out", dir_okay=False, help="Output file path"),
    format: str = typer.Option("sqlite", "--format", help="Export format: sqlite or csv"),
    overwrite: bool = typer.Option(False, "--overwrite", help="Overwrite existing output file"),
    since: str | None = typer.Option(
        None,
        "--since",
        help="Only export entries strictly after this RFC3339 timestamp (e.g. 2026-02-22T00:00:00Z)",
    ),
) -> None:
    """
    Export local audit logs (including rotated .gz archives) to SQLite or CSV.

    This is an offline convenience tool: it reads files under `$CLAWMESH_HOME/audit/`.
    """

    home = key_file().parent
    fmt = str(format).strip().lower()
    if fmt not in ("sqlite", "csv"):
        console.print("--format must be 'sqlite' or 'csv'")
        raise typer.Exit(code=2)

    if fmt == "sqlite":
        count = export_audit_to_sqlite(home, out, overwrite=overwrite, since=since)
    else:
        count = export_audit_to_csv(home, out, overwrite=overwrite, since=since)

    console.print(f"audit-export format={fmt} entries={count} out={out}")


@app.command("diff-screenshots")
def diff_screenshots(
    job_id_a: str = typer.Argument(..., help="Job ID, e.g. job_<uuid>"),
    job_id_b: str = typer.Argument(..., help="Job ID, e.g. job_<uuid>"),
    worker: str = typer.Option(_default_worker_url(), help="Worker base URL"),
    seq_a: Optional[int] = typer.Option(
        None, "--seq-a", min=0, help="Screenshot seq for job A (auto if only one screenshot)"
    ),
    seq_b: Optional[int] = typer.Option(
        None, "--seq-b", min=0, help="Screenshot seq for job B (auto if only one screenshot)"
    ),
    out: Optional[Path] = typer.Option(
        None, "-o", "--out", dir_okay=False, help="Output diff PNG path (requires Pillow)"
    ),
    json_out: bool = typer.Option(False, "--json", help="Output pure JSON"),
) -> None:
    """
    Download two job screenshots and produce a pixel-level diff PNG.

    Requires the optional `Pillow` dependency (`pip install -e 'cli[diff]'`).
    If Pillow isn't installed, this command falls back to a byte-level compare.
    """

    key_path = key_file()
    if not key_path.exists():
        console.print("Run `clawmesh init` first")
        raise typer.Exit(code=2)
    key = load_key(key_path)

    worker_base = worker.rstrip("/")
    client = ClawMeshHttpClient(worker_base, key)

    def _screenshot_seqs(records: object) -> list[int]:
        if not isinstance(records, list):
            return []
        out_seqs: list[int] = []
        for r in records:
            if not isinstance(r, dict):
                continue
            action = r.get("action")
            is_shot = action == "Screenshot" or (isinstance(action, dict) and "Screenshot" in action)
            if not is_shot:
                continue
            try:
                out_seqs.append(int(r.get("seq", 0)))
            except Exception:
                continue
        return out_seqs

    try:
        if seq_a is None:
            rec_a = client.get_json(f"/job/{job_id_a}/evidence")
            seqs = _screenshot_seqs(rec_a)
            if not seqs:
                console.print(f"No screenshot found in evidence for {job_id_a}")
                raise typer.Exit(code=2)
            if len(seqs) != 1:
                console.print(f"Multiple screenshots exist for {job_id_a}: seq={seqs} (use --seq-a)")
                raise typer.Exit(code=2)
            seq_a = seqs[0]

        if seq_b is None:
            rec_b = client.get_json(f"/job/{job_id_b}/evidence")
            seqs = _screenshot_seqs(rec_b)
            if not seqs:
                console.print(f"No screenshot found in evidence for {job_id_b}")
                raise typer.Exit(code=2)
            if len(seqs) != 1:
                console.print(f"Multiple screenshots exist for {job_id_b}: seq={seqs} (use --seq-b)")
                raise typer.Exit(code=2)
            seq_b = seqs[0]

        png_a = client.get_bytes(f"/job/{job_id_a}/screenshot?seq={seq_a}")
        png_b = client.get_bytes(f"/job/{job_id_b}/screenshot?seq={seq_b}")
    finally:
        client.close()

    out_path = out or Path(f"diff-{job_id_a}-{seq_a}-{job_id_b}-{seq_b}.png")

    identical: bool
    mode: str
    message: str

    try:
        from io import BytesIO

        from PIL import Image, ImageChops, ImageOps  # type: ignore[import-not-found]

        img_a = Image.open(BytesIO(png_a)).convert("RGBA")
        img_b = Image.open(BytesIO(png_b)).convert("RGBA")

        max_w = max(img_a.size[0], img_b.size[0])
        max_h = max(img_a.size[1], img_b.size[1])

        def pad(img: Image.Image) -> Image.Image:
            if img.size == (max_w, max_h):
                return img
            padded = Image.new("RGBA", (max_w, max_h), (0, 0, 0, 0))
            padded.paste(img, (0, 0))
            return padded

        a = pad(img_a)
        b = pad(img_b)
        diff = ImageChops.difference(a, b)
        identical = diff.getbbox() is None

        out_path.parent.mkdir(parents=True, exist_ok=True)
        diff_vis = ImageOps.autocontrast(diff)
        diff_vis.save(out_path, format="PNG")

        mode = "pixel"
        message = "identical" if identical else "different"
    except Exception as e:
        identical = png_a == png_b
        mode = "bytes"
        message = (
            f"Pillow not available or diff failed ({e}); used byte-compare instead: "
            f"{'identical' if identical else 'different'}"
        )

        if not identical:
            out_path.parent.mkdir(parents=True, exist_ok=True)
            a_path = out_path.with_name(out_path.stem + "-a.png")
            b_path = out_path.with_name(out_path.stem + "-b.png")
            a_path.write_bytes(png_a)
            b_path.write_bytes(png_b)

    out_obj = {
        "worker": worker_base,
        "job_a": job_id_a,
        "seq_a": seq_a,
        "job_b": job_id_b,
        "seq_b": seq_b,
        "mode": mode,
        "identical": identical,
        "out": str(out_path),
        "message": message,
    }

    if json_out:
        _print_json(out_obj)
        return

    console.print(f"diff-screenshots mode={mode} identical={identical} out={out_path}")
    console.print(message)


@app.command("export-evidence")
def export_evidence(
    job_id: str = typer.Argument(..., help="Job ID, e.g. job_<uuid>"),
    out: Path = typer.Option(..., "-o", "--out", dir_okay=False, help="Output JSON file path"),
    worker: str = typer.Option(_default_worker_url(), help="Worker base URL"),
) -> None:
    key_path = key_file()
    if not key_path.exists():
        console.print("Run `clawmesh init` first")
        raise typer.Exit(code=2)
    key = load_key(key_path)

    worker_base = worker.rstrip("/")
    client = ClawMeshHttpClient(worker_base, key)
    try:
        records = client.get_json(f"/job/{job_id}/evidence")
        devices = client.get_json("/devices")
    finally:
        client.close()

    if not isinstance(records, list):
        console.print("Worker returned invalid evidence response")
        raise typer.Exit(code=1)

    worker_pub = ""
    if isinstance(devices, dict):
        worker_pub = str(devices.get("self_public_key") or "")
    if not worker_pub:
        console.print("Worker returned invalid devices response; cannot verify signatures")
        raise typer.Exit(code=1)

    errors = verify_evidence_records(records, worker_public_key_hex=worker_pub)
    if errors:
        console.print("[red]Evidence verification failed[/red]")
        for e in errors:
            console.print(f"- {e}")
        raise typer.Exit(code=1)

    doc = {
        "schema": "clawmesh:evidence_export:v1",
        "exported_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "worker_url": worker_base,
        "worker_public_key": worker_pub,
        "job_id": job_id,
        "records": records,
    }
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(doc, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    console.print(f"Evidence exported to {out}")


@app.command("import-evidence")
def import_evidence(
    path: Path = typer.Argument(..., exists=True, dir_okay=False, help="Evidence export JSON file"),
    json_out: bool = typer.Option(False, "--json", help="Output pure JSON"),
    trusted_key: Optional[str] = typer.Option(
        None,
        "--trusted-key",
        help="Trusted worker public key hex to verify signatures (overrides embedded worker_public_key)",
    ),
) -> None:
    raw = path.read_text(encoding="utf-8")
    doc = json.loads(raw)
    if not isinstance(doc, dict):
        console.print("Invalid evidence export: expected JSON object")
        raise typer.Exit(code=2)

    job_id = str(doc.get("job_id") or "")
    records = doc.get("records") or doc.get("evidence") or []
    worker_pub = str(doc.get("worker_public_key") or doc.get("worker_public_key_hex") or "")
    if not isinstance(records, list) or not worker_pub:
        console.print("Invalid evidence export: missing records or worker_public_key")
        raise typer.Exit(code=2)

    if trusted_key is not None:
        tk = trusted_key.strip()
        if not tk:
            console.print("Invalid --trusted-key (empty)")
            raise typer.Exit(code=2)
        try:
            _ = bytes.fromhex(tk)
        except Exception:
            console.print("Invalid --trusted-key (expected hex)")
            raise typer.Exit(code=2)
        worker_pub = tk

    errors = verify_evidence_records(records, worker_public_key_hex=worker_pub)
    if json_out:
        _print_json(
            {
                "job_id": job_id,
                "verified": not bool(errors),
                "worker_public_key_used": worker_pub,
                "errors": errors,
                "records": records,
            }
        )
        if errors:
            raise typer.Exit(code=1)
        return

    if errors:
        console.print("[red]Evidence verification failed[/red]")
        for e in errors:
            console.print(f"- {e}")
        raise typer.Exit(code=1)
    console.print("[green]Evidence import verified[/green]")
    if job_id:
        console.print(f"job_id={job_id}")


@app.command("sync-evidence")
def sync_evidence(
    from_worker: str = typer.Option(..., "--from", help="Source worker base URL"),
    to_worker: str = typer.Option(
        _default_worker_url(),
        "--to",
        help="Trusted worker base URL (used to look up the pinned public key for the source fingerprint)",
    ),
    job_id: Optional[str] = typer.Option(None, "--job-id", help="Job ID, e.g. job_<uuid>"),
    sync_all: bool = typer.Option(False, "--all", help="Sync all job IDs from local job cache"),
    out_dir: Optional[Path] = typer.Option(
        None,
        "--out-dir",
        file_okay=False,
        help="Directory to write evidence export JSON files (defaults to ~/.clawmesh/synced_evidence/<source_fp>/)",
    ),
    json_out: bool = typer.Option(False, "--json", help="Output pure JSON"),
) -> None:
    """
    Sync evidence exports across devices by downloading evidence from `--from` and writing
    verified export JSON files locally.

    Signature verification uses the source worker public key pinned in `--to` worker's peer
    list when available (preferred), otherwise falls back to the source worker's self-reported
    public key from `/devices`.
    """
    if sync_all and job_id:
        console.print("--all cannot be combined with --job-id")
        raise typer.Exit(code=2)
    if not sync_all and not job_id:
        console.print("Provide --job-id or --all")
        raise typer.Exit(code=2)

    key_path = key_file()
    if not key_path.exists():
        console.print("Run `clawmesh init` first")
        raise typer.Exit(code=2)
    key = load_key(key_path)

    from_base = from_worker.rstrip("/")
    to_base = to_worker.rstrip("/")

    job_ids: list[str] = []
    if sync_all:
        entries = read_last_entries(job_cache_file(), limit=10_000)
        seen: set[str] = set()
        for e in entries:
            if not isinstance(e, dict):
                continue
            w = str(e.get("worker") or "").strip().rstrip("/")
            if w != from_base:
                continue
            jid = str(e.get("job_id") or "").strip()
            if not jid or jid in seen:
                continue
            seen.add(jid)
            job_ids.append(jid)

        if not job_ids:
            console.print("job cache has no entries to sync (run jobs first)")
            raise typer.Exit(code=2)
    else:
        job_ids = [str(job_id).strip()]

    # Fetch /devices once per worker and reuse the client for evidence fetches.
    src_client = ClawMeshHttpClient(from_base, key)
    try:
        src_devices = src_client.get_json("/devices")
    except Exception as e:
        src_client.close()
        console.print(f"failed to fetch source /devices: {e}")
        raise typer.Exit(code=1)
    if not isinstance(src_devices, dict):
        src_client.close()
        console.print("Source worker returned invalid /devices response")
        raise typer.Exit(code=1)

    src_fp = str(src_devices.get("self_fingerprint") or "").strip()
    src_self_pub = str(src_devices.get("self_public_key") or "").strip()
    if not src_fp or not src_self_pub:
        src_client.close()
        console.print("Source worker /devices missing self_fingerprint/self_public_key")
        raise typer.Exit(code=1)

    trusted_pub = ""
    dst_client = ClawMeshHttpClient(to_base, key)
    try:
        try:
            dst_devices = dst_client.get_json("/devices")
        except Exception:
            dst_devices = None
    finally:
        dst_client.close()
    if isinstance(dst_devices, dict):
        peers = dst_devices.get("peers") or []
        if isinstance(peers, list):
            for p in peers:
                if not isinstance(p, dict):
                    continue
                if str(p.get("fingerprint") or "").strip() == src_fp:
                    trusted_pub = str(p.get("public_key") or "").strip()
                    break

    if not trusted_pub:
        # Fall back to CLI peers.yml (if present).
        try:
            from .peers import load_peers

            peers = load_peers(peers_file())
            ent = peers.get(src_fp)
            if ent is not None:
                trusted_pub = str(ent.public_key or "").strip()
        except Exception:
            trusted_pub = ""

    warn: str | None = None
    if not trusted_pub:
        trusted_pub = src_self_pub
        warn = "trusted key not found in destination peer list; used source self_public_key"

    base_dir = out_dir or (job_cache_file().parent / "synced_evidence" / src_fp)
    base_dir.mkdir(parents=True, exist_ok=True)

    results: list[dict[str, object]] = []
    for jid in job_ids:
        try:
            records = src_client.get_json(f"/job/{jid}/evidence")
        except Exception as e:
            results.append({"job_id": jid, "ok": False, "error": str(e)})
            continue
        if not isinstance(records, list):
            results.append({"job_id": jid, "ok": False, "error": "invalid evidence response"})
            continue

        try:
            errors = verify_evidence_records(records, worker_public_key_hex=trusted_pub)
        except Exception as e:
            results.append({"job_id": jid, "ok": False, "error": f"verify failed: {e}"})
            continue
        if errors:
            results.append({"job_id": jid, "ok": False, "error": "evidence verification failed", "errors": errors})
            continue

        head_hash = ""
        if records and isinstance(records[-1], dict):
            head_hash = str(records[-1].get("hash") or "")

        doc = {
            "schema": "clawmesh:evidence_export:v1",
            "exported_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            "worker_url": from_base,
            "worker_fingerprint": src_fp,
            "worker_public_key": trusted_pub,
            "worker_public_key_reported": src_self_pub,
            "job_id": jid,
            "evidence_head_hash": head_hash,
            "records": records,
        }

        out_path = base_dir / f"{jid}.json"
        out_path.write_text(json.dumps(doc, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        results.append({"job_id": jid, "ok": True, "out": str(out_path), "evidence_head_hash": head_hash})

    src_client.close()

    out_obj: dict[str, object] = {
        "ok": all(bool(r.get("ok")) for r in results),
        "from": from_base,
        "to": to_base,
        "source_fingerprint": src_fp,
        "trusted_public_key_used": trusted_pub,
        "results": results,
    }
    if warn:
        out_obj["warning"] = warn

    if json_out:
        _print_json(out_obj)
        if not out_obj["ok"]:
            raise typer.Exit(code=1)
        return

    if warn:
        console.print(f"[yellow]warning[/yellow] {warn}")
    ok_count = sum(1 for r in results if r.get("ok"))
    console.print(f"synced evidence: ok={ok_count}/{len(results)} dir={base_dir}")
    for r in results:
        if not r.get("ok"):
            console.print(f"[red]failed[/red] job_id={r.get('job_id')} err={r.get('error')}")
        else:
            console.print(f"job_id={r.get('job_id')} out={r.get('out')}")

    if not out_obj["ok"]:
        raise typer.Exit(code=1)


@app.command()
def doctor(
    worker: str = typer.Option(_default_worker_url(), help="Worker base URL"),
    json_out: bool = typer.Option(False, "--json", help="Output pure JSON"),
) -> None:
    """
    Diagnose common local setup problems.

    This command is safe to run; it does not modify state.
    """
    checks: list[tuple[str, bool, str]] = []

    # Key material
    kf = key_file()
    if not kf.exists():
        checks.append(("key.json present", False, f"missing: {kf} (run `clawmesh init`)"))
        key = None
    else:
        try:
            key = load_key(kf)
            checks.append(("key.json readable", True, f"fingerprint={key.fingerprint}"))
        except Exception as e:
            checks.append(("key.json readable", False, str(e)))
            key = None

    # Config
    cfg_path = config_file()
    cfg = None
    if not cfg_path.exists():
        checks.append(("config.yml present", False, f"missing: {cfg_path} (run `clawmesh init`)"))
    else:
        try:
            import yaml

            cfg = yaml.safe_load(cfg_path.read_text(encoding="utf-8")) or {}
            checks.append(("config.yml readable", True, "ok"))
        except Exception as e:
            checks.append(("config.yml readable", False, str(e)))

    require_key_encryption = False
    if cfg:
        v = (cfg or {}).get("require_key_encryption")
        if isinstance(v, bool):
            require_key_encryption = v
        elif isinstance(v, int):
            require_key_encryption = v != 0
        elif isinstance(v, str):
            require_key_encryption = v.strip().lower() in ("1", "true", "yes", "y", "on")
    if require_key_encryption:
        if not kf.exists():
            checks.append(("key.json encrypted", False, "missing key.json"))
        else:
            try:
                raw_key = json.loads(kf.read_text(encoding="utf-8"))
                is_encrypted = isinstance(raw_key, dict) and "encryption" in raw_key
            except Exception:
                is_encrypted = False
            detail = "ok" if is_encrypted else "config requires encryption; regenerate key.json with CLAWMESH_KEY_PASSPHRASE"
            checks.append(("key.json encrypted", is_encrypted, detail))

    # Worker reachability
    try:
        import httpx

        worker_base = worker.rstrip("/")
        try:
            resp = httpx.get(f"{worker_base}/health?deep=1", timeout=5.0)
            resp.raise_for_status()
            health = resp.json()
        except Exception:
            resp = httpx.get(f"{worker_base}/health", timeout=5.0)
            resp.raise_for_status()
            health = resp.json()
        if not isinstance(health, dict):
            raise ValueError("invalid /health response")

        checks.append(("worker reachable", True, f"version={health.get('version')}"))
        checks.append(("worker health ok", bool(health.get("ok")), "ok" if health.get("ok") else "failed"))

        raw_checks = health.get("checks")
        if isinstance(raw_checks, list):
            for c in raw_checks:
                if not isinstance(c, dict):
                    continue
                name = str(c.get("name") or "")
                ok = bool(c.get("ok"))
                msg = str(c.get("message") or "")
                if not name:
                    continue
                detail = msg or ("ok" if ok else "failed")
                checks.append((f"worker:{name}", ok, detail))
    except Exception as e:
        checks.append(("worker reachable", False, str(e)))
        health = {}

    # Runtime prerequisites for Playwright executor
    executor = str((cfg or {}).get("executor") or "").strip().lower() if cfg else ""
    if executor == "playwright":
        node_bin = str((cfg or {}).get("node_binary") or "node")
        node_ok = shutil.which(node_bin) is not None
        checks.append(("node installed", node_ok, node_bin))

        npm_ok = shutil.which("npm") is not None
        checks.append(("npm installed", npm_ok, "npm"))

        agent_dir = str((cfg or {}).get("agent_browser_dir") or "").strip()
        if agent_dir:
            p = Path(agent_dir).expanduser()
            checks.append(("agent_browser_dir exists", p.exists(), str(p)))
            checks.append(("runner.mjs present", p.joinpath("runner.mjs").exists(), "runner.mjs"))
            checks.append(
                ("node_modules present", p.joinpath("node_modules").exists(), "node_modules")
            )
        else:
            checks.append(("agent_browser_dir set", False, "missing in config.yml"))

        browser_path = str((cfg or {}).get("browser_path") or "").strip()
        if browser_path:
            bp = Path(browser_path).expanduser()
            ok_path = bp.exists()
            checks.append(("browser_path exists", ok_path, str(bp)))
            if ok_path:
                sha = _sha256_file(bp)
                allow = (cfg or {}).get("browser_allowed_sha256") or []
                allow_norm = {str(a).strip().lower() for a in allow}
                checks.append(
                    ("browser sha256 pinned", sha.lower() in allow_norm, f"sha256={sha}")
                )
        else:
            checks.append(("browser_path set", False, "missing in config.yml"))

    if json_out:
        _print_json(
            {
                "worker": worker.rstrip("/"),
                "health": health,
                "checks": [{"name": n, "ok": ok, "detail": d} for (n, ok, d) in checks],
            }
        )
        if any(not ok for (_n, ok, _d) in checks):
            raise typer.Exit(code=1)
        return

    table = Table(title="ClawMesh Doctor", show_header=True, header_style="bold")
    table.add_column("Check")
    table.add_column("Status")
    table.add_column("Detail")

    for name, ok, detail in checks:
        status = "[green]OK[/green]" if ok else "[red]FAIL[/red]"
        table.add_row(name, status, detail)
    console.print(table)


@app.command()
def revoke(
    fingerprint: str = typer.Argument(..., help="Peer fingerprint to revoke"),
    worker: str = typer.Option(_default_worker_url(), help="Worker base URL"),
) -> None:
    key_path = key_file()
    if not key_path.exists():
        console.print("Run `clawmesh init` first")
        raise typer.Exit(code=2)
    key = load_key(key_path)

    client = ClawMeshHttpClient(worker, key)
    try:
        resp = client.delete_json(f"/device/{fingerprint}")
    finally:
        client.close()

    console.print("Revoked:")
    console.print_json(data=resp)


@app.command("mcp-serve")
def mcp_serve(
    worker: str = typer.Option(_default_worker_url(), help="Worker base URL"),
    key_path: Optional[Path] = typer.Option(None, exists=True, dir_okay=False, help="Path to key.json"),
) -> None:
    """
    Start an MCP stdio server.

    Note: stdio transport uses stdout for the protocol. Do not print to stdout
    after startup.
    """
    # Some CLI frameworks can wrap stdio streams. MCP stdio transport must use
    # the real underlying pipes.
    import sys

    sys.stdin = sys.__stdin__
    sys.stdout = sys.__stdout__
    run_stdio_server(worker_url=worker, key_path=key_path)


def main() -> None:
    app()
