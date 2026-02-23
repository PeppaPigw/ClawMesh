from __future__ import annotations

import math
import re
from dataclasses import dataclass
from typing import Iterable


@dataclass(frozen=True)
class Sample:
    name: str
    labels: dict[str, str]
    value: float


_LINE_RE = re.compile(
    r"^([a-zA-Z_:][a-zA-Z0-9_:]*)(?:\{([^}]*)\})?\s+([-+]?(?:\d+\.?\d*|\.\d+)(?:[eE][-+]?\d+)?)$"
)
_LABEL_RE = re.compile(r'([a-zA-Z_][a-zA-Z0-9_]*)\s*=\s*"((?:\\.|[^"])*)"')


def parse_prometheus_text(text: str) -> list[Sample]:
    """
    Parses Prometheus exposition format into samples.

    This is intentionally minimal (enough for ClawMesh's `/metrics` parsing).
    """
    out: list[Sample] = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        m = _LINE_RE.match(line)
        if not m:
            continue
        name = m.group(1)
        labels_raw = m.group(2) or ""
        value_raw = m.group(3)
        try:
            value = float(value_raw)
        except Exception:
            continue

        labels: dict[str, str] = {}
        if labels_raw:
            for lm in _LABEL_RE.finditer(labels_raw):
                k = lm.group(1)
                v = lm.group(2)
                labels[k] = v.replace('\\"', '"')

        out.append(Sample(name=name, labels=labels, value=value))
    return out


def sum_values(
    samples: Iterable[Sample],
    name: str,
    *,
    labels: dict[str, str] | None = None,
) -> float:
    total = 0.0
    for s in samples:
        if s.name != name:
            continue
        if labels:
            ok = True
            for k, v in labels.items():
                if s.labels.get(k) != v:
                    ok = False
                    break
            if not ok:
                continue
        total += s.value
    return total


def histogram_quantile(
    samples: Iterable[Sample],
    bucket_name: str,
    q: float,
    *,
    labels: dict[str, str] | None = None,
) -> float | None:
    """
    Approximate PromQL's histogram_quantile() for a single histogram bucket series.

    We aggregate all matching bucket samples by `le` and compute a quantile.
    Returns `None` when no buckets are present.
    """
    if not (0.0 <= q <= 1.0):
        raise ValueError("q must be between 0 and 1")

    buckets: dict[float, float] = {}
    for s in samples:
        if s.name != bucket_name:
            continue
        if labels:
            ok = True
            for k, v in labels.items():
                if s.labels.get(k) != v:
                    ok = False
                    break
            if not ok:
                continue
        le_raw = s.labels.get("le")
        if le_raw is None:
            continue
        le = math.inf if le_raw == "+Inf" else float(le_raw)
        buckets[le] = buckets.get(le, 0.0) + s.value

    if not buckets:
        return None

    pairs = sorted(buckets.items(), key=lambda t: t[0])
    total = pairs[-1][1]
    if total <= 0:
        return 0.0

    rank = q * total
    prev_le = 0.0
    prev_count = 0.0
    for le, count in pairs:
        if count >= rank:
            if le == math.inf:
                return None
            bucket_count = count - prev_count
            if bucket_count <= 0:
                return le
            # Linear interpolation within the bucket.
            frac = (rank - prev_count) / bucket_count
            return prev_le + (le - prev_le) * frac
        prev_le = le if le != math.inf else prev_le
        prev_count = count

    return None

