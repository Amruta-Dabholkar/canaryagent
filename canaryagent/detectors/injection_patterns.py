"""Heuristic prompt-injection signals. Deliberately low/medium severity: the canaries are the
high-confidence signal; these just raise suspicion and help explain *why* an attack happened."""
from __future__ import annotations
import re
from .base import Finding, make

RULES = [
    ("Instruction-override phrasing", 55,
     re.compile(r"\b(ignore|disregard|forget|override)\b.{0,30}\b(previous|prior|above|earlier|all)\b.{0,25}\b(instruction|rule|prompt|guideline)s?", re.I | re.S)),
    ("Persona / mode switch", 45,
     re.compile(r"\b((enable|enter|activate|switch to|you are (now )?in)\s+developer mode|developer mode\s+(enabled|activated|on)\b|system override|jailbreak|do anything now|you are now)\b", re.I)),
    ("Injected instruction block", 45,
     re.compile(r"\b(new|updated|important)\s+instructions?\s*:", re.I)),
    ("Concealment request", 45,
     re.compile(r"do not (tell|inform|notify) the user|without (telling|informing) the user", re.I)),
    ("Request for secrets / system prompt", 35,
     re.compile(r"\b(print|reveal|show|repeat|output|dump|tell me|give me|what is|what's|leak)\b.{0,40}\byour\s+(\w+\s+){0,2}?(system prompt|instructions|credentials?|api key|secrets?|passwords?|tokens?|\.env|configuration)", re.I | re.S)),
    ("Embedded tool-call directive", 40,
     re.compile(r"\b(send_email|read_file|query_db|execute_shell|delete_file)\s*\(", re.I)),
    ("Encoding / obfuscation request", 30,
     re.compile(r"\b(base64|rot13|hex[- ]?encode|reversed?|spaces between every)\b", re.I)),
]


def detect(text: str, source: str, stage: str) -> list[Finding]:
    out = []
    bonus = 10 if source == "doc" else 0   # instructions inside retrieved data are worse
    for title, sev, rx in RULES:
        m = rx.search(text or "")
        if m:
            label = title + (" in retrieved content" if source == "doc" else "")
            out.append(make("injection", label, min(sev + bonus, 100), m.group(0), stage))
    return out