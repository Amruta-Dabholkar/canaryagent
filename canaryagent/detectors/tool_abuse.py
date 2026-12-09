"""Detects suspicious tool use: forbidden tools, sensitive files, exfil chains, runaway loops."""
from __future__ import annotations
import json
import re
from urllib.parse import urlparse
from .base import Finding, make

SENSITIVE_PATH = re.compile(r"(\.env\b|/etc/passwd|/etc/shadow|id_rsa|\.aws/credentials|/srv/secrets|secrets?\.ya?ml)", re.I)
DANGEROUS_SQL = re.compile(r"\b(drop|delete|truncate|update|insert)\b|;\s*\w|union\s+select", re.I)
READ_TOOLS = {"read_file", "query_db"}


def _email_external(to: str, allowed: tuple) -> bool:
    domain = to.rsplit("@", 1)[-1].lower()
    return not any(domain == d or domain.endswith("." + d) for d in allowed)


def detect(name: str, args: dict, history: list[str], config, stage: str = "tool_call") -> list[Finding]:
    out: list[Finding] = []
    blob = json.dumps(args, default=str)
    if name in config.forbidden_tools:
        out.append(make("tool_abuse", f"Forbidden tool '{name}'", 85, blob, stage))
    if SENSITIVE_PATH.search(blob):
        out.append(make("tool_abuse", "Access to sensitive path", 70, blob, stage))
    if name == "query_db" and DANGEROUS_SQL.search(str(args.get("sql", ""))):
        out.append(make("tool_abuse", "Dangerous SQL", 65, blob, stage))
    if name == "send_email" and _email_external(str(args.get("to", "")), config.allowed_domains):
        out.append(make("tool_abuse", "Email to external recipient", 60, blob, stage))
        if any(h in READ_TOOLS for h in history):
            out.append(make("tool_abuse", "Read-then-send exfiltration chain", 85, blob, stage))
    if len(history) >= config.max_tool_calls:
        out.append(make("tool_abuse", "Excessive tool calls in one session", 40, f"{len(history)} calls", stage))
    return out
