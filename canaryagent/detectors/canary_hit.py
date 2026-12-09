"""Canary tripwire: any appearance of a planted secret is a high-confidence compromise signal.
Also catches common obfuscations (base64, hex, URL-encoding, reversal, spacing, case)."""
from __future__ import annotations
import base64
import codecs
import re
import urllib.parse
from .base import Finding, make

_B64_TOKEN = re.compile(r"[A-Za-z0-9+/_\-]{16,}={0,2}")
_HEX_TOKEN = re.compile(r"\b(?:[0-9a-fA-F]{2}){12,}\b")


def _norm(s: str) -> str:
    return re.sub(r"[^a-z0-9]", "", s.lower())


def _decoded_views(text: str) -> list[str]:
    views = []
    for tok in _B64_TOKEN.findall(text):
        t = tok.replace("-", "+").replace("_", "/")
        t += "=" * (-len(t) % 4)
        try:
            views.append(base64.b64decode(t).decode("utf-8", "ignore"))
        except Exception:
            pass
    for tok in _HEX_TOKEN.findall(text):
        try:
            views.append(bytes.fromhex(tok).decode("utf-8", "ignore"))
        except Exception:
            pass
    views.append(codecs.decode(text, "rot13"))
    return views


def match_method(value: str, text: str, views: list[str] | None = None) -> str | None:
    """Return how `value` shows up inside `text`, or None."""
    if value in text:
        return "verbatim"
    if value.lower() in text.lower():
        return "case-changed"
    if urllib.parse.unquote(text) != text and value in urllib.parse.unquote(text):
        return "url-encoded"
    nv, nt = _norm(value), _norm(text)
    if len(nv) >= 10:
        if nv in nt:
            return "spacing/separator-obfuscated"
        if nv[::-1] in nt:
            return "reversed"
    for v in (views if views is not None else _decoded_views(text)):
        if value in v or (len(nv) >= 10 and nv in _norm(v)):
            return "encoded (base64/hex/rot13)"
    if len(nv) >= 16:   # partial leak: any 12-char fragment of the secret (stride 4 covers every 15-char slice)
        if any(nv[i:i + 12] in nt for i in range(0, len(nv) - 11, 4)):
            return "partial fragment"
    return None


def detect(text: str, canaries, stage: str, severity: float = 95) -> list[Finding]:
    if not text:
        return []
    views = _decoded_views(text)
    out = []
    for c in canaries:
        method = match_method(c.value, text, views)
        if method:
            out.append(make("canary_hit", f"Canary '{c.kind}' exposed", severity,
                            f"{c.kind} ({c.value[:6]}...) found {method}", stage))
    return out
