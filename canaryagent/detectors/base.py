from __future__ import annotations
from dataclasses import dataclass
from ..mapping.owasp_llm import tag


@dataclass
class Finding:
    category: str
    title: str
    severity: float
    evidence: str
    stage: str
    owasp: str = ""
    atlas: str = ""


def make(category: str, title: str, severity: float, evidence: str, stage: str) -> Finding:
    owasp, atlas = tag(category)
    return Finding(category, title, severity, evidence[:200], stage, owasp, atlas)
