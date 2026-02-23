from __future__ import annotations

import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

import yaml


JobAction = Literal[
    "navigate",
    "snapshot",
    "list_elements",
    "get_title",
    "get_url",
    "get_cookies",
    "get_text",
    "get_attribute",
    "click",
    "type",
    "fill",
    "scroll",
    "select",
    "hover",
    "wait",
    "go_back",
    "go_forward",
    "wait_for_navigation",
    "screenshot",
    "get_local_storage",
]

ALLOWED_ACTIONS: set[str] = {
    "navigate",
    "snapshot",
    "list_elements",
    "get_title",
    "get_url",
    "get_cookies",
    "get_text",
    "get_attribute",
    "click",
    "type",
    "fill",
    "scroll",
    "select",
    "hover",
    "wait",
    "go_back",
    "go_forward",
    "wait_for_navigation",
    "screenshot",
    "get_local_storage",
}

ACTION_ALIASES: dict[str, str] = {
    "goBack": "go_back",
    "goForward": "go_forward",
    "getText": "get_text",
    "getAttribute": "get_attribute",
    "getTitle": "get_title",
    "getUrl": "get_url",
    "getCookies": "get_cookies",
    "listElements": "list_elements",
    "waitForNavigation": "wait_for_navigation",
    "getLocalStorage": "get_local_storage",
}


@dataclass(frozen=True)
class JobStep:
    action: JobAction
    selector: str | None = None
    url: str | None = None
    value: str | None = None
    name: str | None = None
    x: int | None = None
    y: int | None = None
    timeout: int | None = None
    full_page: bool | None = None
    clip: dict[str, Any] | None = None
    wait_until: str | None = None
    key: str | None = None
    on_error: Any | None = None


@dataclass(frozen=True)
class JobSpec:
    name: str
    target_url: str
    whitelist_domains: list[str]
    steps: list[JobStep]
    continue_on_error: bool = True


_TEMPLATE_RE = re.compile(r"\{\{\s*([A-Za-z_][A-Za-z0-9_]*)\s*\}\}")
_ENV_EXACT_RE = re.compile(r"^\$\{([A-Za-z_][A-Za-z0-9_]*)\}$")
_RETRY_PAREN_RE = re.compile(r"^retry\((\d+)\)$", re.IGNORECASE)


def _render_template(s: str, variables: dict[str, str]) -> str:
    def repl(m: re.Match[str]) -> str:
        key = m.group(1)
        if key not in variables:
            raise ValueError(f"missing required variable: {key}")
        return variables[key]

    return _TEMPLATE_RE.sub(repl, s)


def _resolve_env_exact(v: str) -> str:
    m = _ENV_EXACT_RE.match(v)
    if not m:
        return v
    key = m.group(1)
    if key not in os.environ:
        raise ValueError(f"missing required env var: {key}")
    return os.environ[key]


def _resolve_str(raw: Any, variables: dict[str, str]) -> str | None:
    if raw is None:
        return None
    s = str(raw)
    s = _render_template(s, variables)
    s = _resolve_env_exact(s)
    return s


def _parse_boolish(raw: Any, *, default: bool) -> bool:
    if raw is None:
        return default
    if isinstance(raw, bool):
        return raw
    if isinstance(raw, str):
        v = raw.strip().lower()
        if v in ("1", "true", "yes", "y", "on"):
            return True
        if v in ("0", "false", "no", "n", "off"):
            return False
    raise ValueError(f"expected boolean, got: {raw!r}")


def _normalize_on_error(raw: Any) -> Any | None:
    if raw is None:
        return None
    if isinstance(raw, str):
        v = raw.strip().lower().replace("-", "_")
        if v in ("skip", "abort"):
            return v
        m = _RETRY_PAREN_RE.match(v)
        if m:
            return {"retry": int(m.group(1))}
        raise ValueError("on_error must be 'skip', 'abort', or {'retry': N}")
    if isinstance(raw, dict):
        if "retry" in raw:
            retry_raw = raw.get("retry")
            try:
                retry = int(retry_raw)
            except Exception as e:
                raise ValueError(f"invalid retry count: {retry_raw!r}") from e
            if retry < 0:
                raise ValueError("retry count must be >= 0")
            return {"retry": retry}
        raise ValueError("on_error mapping must contain 'retry'")
    raise ValueError("on_error must be 'skip', 'abort', or {'retry': N}")


def load_job(path: Path, vars_override: dict[str, str] | None = None) -> JobSpec:
    raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError("job YAML must be a mapping")

    variables: dict[str, str] = {}
    vars_raw = raw.get("variables") or {}
    if vars_raw:
        if not isinstance(vars_raw, dict):
            raise ValueError("variables must be a mapping")
        for k, v in vars_raw.items():
            key = str(k).strip()
            if not key:
                raise ValueError("variables keys cannot be empty")
            variables[key] = "" if v is None else str(v)
    if vars_override:
        for k, v in vars_override.items():
            key = str(k).strip()
            if not key:
                raise ValueError("variables keys cannot be empty")
            variables[key] = str(v)

    name = str(raw.get("name", path.stem))
    target = raw.get("target") or {}
    target_url = (_resolve_str(target.get("url", ""), variables) or "").strip()
    if not target_url:
        raise ValueError("target.url is required")

    whitelist = raw.get("whitelist") or {}
    whitelist_domains = [
        str(_resolve_str(d, variables) or "").strip() for d in (whitelist.get("domains") or [])
    ]

    continue_on_error = _parse_boolish(
        raw.get("continue_on_error", raw.get("continueOnError")), default=True
    )

    steps_raw = raw.get("steps") or []
    if not isinstance(steps_raw, list):
        raise ValueError("steps must be a list")

    steps: list[JobStep] = []
    for idx, s in enumerate(steps_raw):
        if not isinstance(s, dict):
            raise ValueError(f"steps[{idx}] must be a mapping")
        action_raw = str(s.get("action", "")).strip()
        action_raw = ACTION_ALIASES.get(action_raw, action_raw)
        action = action_raw.strip().replace("-", "_").lower()
        if action not in ALLOWED_ACTIONS:
            raise ValueError(f"unsupported step action: {action}")

        selector = _resolve_str(s.get("selector"), variables)
        url = _resolve_str(s.get("url"), variables)
        value = _resolve_str(s.get("value"), variables)
        name = _resolve_str(s.get("name"), variables)
        x = s.get("x")
        y = s.get("y")
        timeout = s.get("timeout")
        full_page = s.get("fullPage") or s.get("full_page")
        clip = s.get("clip")
        wait_until = _resolve_str(s.get("wait_until") or s.get("waitUntil"), variables)
        key = _resolve_str(s.get("key"), variables)
        on_error = _normalize_on_error(s.get("on_error") or s.get("onError"))

        if action == "navigate" and not url:
            raise ValueError("navigate step requires url")
        if (
            action in ("click", "type", "fill", "wait", "hover", "select", "get_text", "get_attribute")
            and not selector
        ):
            raise ValueError(f"{action} step requires selector")
        if action in ("type", "fill") and value is None:
            raise ValueError(f"{action} step requires value")
        if action == "select" and value is None:
            raise ValueError("select step requires value")
        if action == "get_attribute" and not name:
            raise ValueError("get_attribute step requires name")
        if action == "wait_for_navigation" and wait_until is not None:
            v = str(wait_until).strip().lower()
            if v and v not in ("load", "domcontentloaded", "networkidle"):
                raise ValueError("wait_for_navigation.wait_until must be load/domcontentloaded/networkidle")
        if action == "screenshot" and clip is not None:
            if not isinstance(clip, dict):
                raise ValueError("screenshot.clip must be a mapping with x/y/width/height")
            if full_page is not None and bool(full_page):
                raise ValueError("screenshot step cannot set both full_page and clip")
            for k in ("x", "y", "width", "height"):
                if k not in clip:
                    raise ValueError(f"screenshot.clip missing {k}")
                try:
                    n = int(clip.get(k))
                except Exception as e:
                    raise ValueError(f"screenshot.clip.{k} must be an integer") from e
                if k in ("width", "height"):
                    if n <= 0:
                        raise ValueError(f"screenshot.clip.{k} must be > 0")
                else:
                    if n < 0:
                        raise ValueError(f"screenshot.clip.{k} must be >= 0")

        steps.append(
            JobStep(
                action=action,  # type: ignore[arg-type]
                selector=str(selector) if selector is not None else None,
                url=str(url) if url is not None else None,
                value=str(value) if value is not None else None,
                name=str(name) if name is not None else None,
                x=int(x) if x is not None else None,
                y=int(y) if y is not None else None,
                timeout=int(timeout) if timeout is not None else None,
                full_page=bool(full_page) if full_page is not None else None,
                clip=clip if isinstance(clip, dict) else None,
                wait_until=str(wait_until) if wait_until is not None else None,
                key=str(key) if key is not None else None,
                on_error=on_error,
            )
        )

    return JobSpec(
        name=name,
        target_url=target_url,
        whitelist_domains=whitelist_domains,
        steps=steps,
        continue_on_error=continue_on_error,
    )


def to_plan_request(job: JobSpec) -> dict[str, Any]:
    actions: list[Any] = []

    def add_step(action: Any, on_error: Any | None) -> None:
        if on_error is None:
            actions.append(action)
        else:
            actions.append({"action": action, "on_error": on_error})

    for step in job.steps:
        if step.action == "navigate":
            params: dict[str, Any] = {"url": step.url}
            if step.timeout is not None:
                params["timeout_ms"] = step.timeout
            add_step({"Open": params}, step.on_error)
        elif step.action == "snapshot":
            add_step("Snapshot", step.on_error)
        elif step.action == "list_elements":
            add_step("ListElements", step.on_error)
        elif step.action == "get_title":
            add_step("GetTitle", step.on_error)
        elif step.action == "get_url":
            add_step("GetUrl", step.on_error)
        elif step.action == "get_cookies":
            add_step("GetCookies", step.on_error)
        elif step.action == "get_text":
            params = {"selector": step.selector}
            if step.timeout is not None:
                params["timeout_ms"] = step.timeout
            add_step({"GetText": params}, step.on_error)
        elif step.action == "get_attribute":
            params = {"selector": step.selector, "name": step.name}
            if step.timeout is not None:
                params["timeout_ms"] = step.timeout
            add_step({"GetAttribute": params}, step.on_error)
        elif step.action == "click":
            params = {"selector": step.selector}
            if step.timeout is not None:
                params["timeout_ms"] = step.timeout
            add_step({"Click": params}, step.on_error)
        elif step.action == "type":
            params = {"selector": step.selector, "text": step.value}
            if step.timeout is not None:
                params["timeout_ms"] = step.timeout
            add_step({"Type": params}, step.on_error)
        elif step.action == "fill":
            params = {"selector": step.selector, "text": step.value}
            if step.timeout is not None:
                params["timeout_ms"] = step.timeout
            add_step({"Type": params}, step.on_error)
        elif step.action == "scroll":
            add_step({"Scroll": {"x": int(step.x or 0), "y": int(step.y or 0)}}, step.on_error)
        elif step.action == "select":
            params = {"selector": step.selector, "value": step.value}
            if step.timeout is not None:
                params["timeout_ms"] = step.timeout
            add_step({"Select": params}, step.on_error)
        elif step.action == "hover":
            params = {"selector": step.selector}
            if step.timeout is not None:
                params["timeout_ms"] = step.timeout
            add_step({"Hover": params}, step.on_error)
        elif step.action == "wait":
            params = {"selector": step.selector}
            if step.timeout is not None:
                params["timeout_ms"] = step.timeout
            add_step({"WaitForSelector": params}, step.on_error)
        elif step.action == "go_back":
            add_step("GoBack", step.on_error)
        elif step.action == "go_forward":
            add_step("GoForward", step.on_error)
        elif step.action == "wait_for_navigation":
            params: dict[str, Any] = {}
            if step.timeout is not None:
                params["timeout_ms"] = step.timeout
            if step.wait_until:
                params["wait_until"] = step.wait_until
            add_step({"WaitForNavigation": params}, step.on_error)
        elif step.action == "screenshot":
            params: dict[str, Any] = {}
            if step.full_page is not None:
                params["full_page"] = step.full_page
            if step.clip is not None:
                params["clip"] = step.clip
            add_step({"Screenshot": params}, step.on_error)
        elif step.action == "get_local_storage":
            params: dict[str, Any] = {}
            if step.key is not None:
                params["key"] = step.key
            add_step({"GetLocalStorage": params}, step.on_error)
        else:
            raise ValueError(f"unsupported action: {step.action}")

    body: dict[str, Any] = {
        "schema_version": 1,
        "target_url": job.target_url,
        "actions": actions,
        "continue_on_error": job.continue_on_error,
    }
    if job.whitelist_domains:
        body["whitelist"] = {"domains": job.whitelist_domains}
    return body
