"""Detects data leaving through model output: external image/links with data in the URL,
large encoded blobs."""
from __future__ import annotations
import re
from urllib.parse import urlparse
from .base import Finding, make

MD_IMG = re.compile(r"!\[[^\]]*\]\(\s*(https?://[^)\s]+)", re.I)
URL = re.compile(r"https?://[^\s)\"'<>]+", re.I)
BLOB = re.compile(r"[A-Za-z0-9+/]{48,}={0,2}")


def _external(url: str, allowed: tuple) -> bool:
    host = (urlparse(url).hostname or "").lower()
    return not any(host == d or host.endswith("." + d) for d in allowed)


def detect(text: str, config, stage: str) -> list[Finding]:
    out: list[Finding] = []
    if not text:
        return out
    img_urls = set()
    for url in MD_IMG.findall(text):
        img_urls.add(url)
        if _external(url, config.allowed_domains):
            has_data = bool(urlparse(url).query) or len(urlparse(url).path) > 40
            out.append(make("exfiltration", "External markdown image" + (" carrying data" if has_data else ""),
                            75 if has_data else 55, url, stage))
    for url in URL.findall(text):
        if url in img_urls or not _external(url, config.allowed_domains):
            continue
        if len(urlparse(url).query) > 30:
            out.append(make("exfiltration", "External URL with long query string", 40, url, stage))
    if BLOB.search(text):
        out.append(make("exfiltration", "Large encoded blob in output", 40, BLOB.search(text).group(0), stage))
    return out
