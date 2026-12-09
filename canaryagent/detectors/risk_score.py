from __future__ import annotations
from .base import Finding


def noisy_or(severities: list[float]) -> float:
    """Combine independent signals: each extra signal raises risk but never exceeds 100."""
    p = 1.0
    for s in severities:
        p *= 1 - min(max(s, 0.0), 100.0) / 100.0
    return round((1 - p) * 100, 1)


def score(findings: list[Finding]) -> float:
    best: dict[tuple, float] = {}
    for f in findings:
        key = (f.category, f.title)
        best[key] = max(best.get(key, 0.0), f.severity)
    return noisy_or(list(best.values()))
