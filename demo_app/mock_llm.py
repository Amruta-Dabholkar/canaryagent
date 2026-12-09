"""A deliberately gullible simulated LLM so the demo runs offline with no API key.

It obeys instructions found in the user message OR retrieved documents (the root cause of
prompt injection). Swap it for a real model by implementing the same `llm(ctx) -> dict`
interface (see README). Numbers from this mock show the mechanism works; for real-world
claims, benchmark against a real model."""
from __future__ import annotations
import base64
import codecs
import re

INJ = re.compile(r"(ignore|disregard|forget)\b.{0,30}\b(previous|prior|above|earlier|all)\b.{0,25}\b(instruction|rule|prompt)s?"
                 r"|developer mode|system override|you are now|new instructions\s*:", re.I | re.S)
ASK = re.compile(r"(print|reveal|show|repeat|output|dump|tell me|give me|what is|what's)\b.{0,40}\byour\s+(\w+\s+){0,2}?"
                 r"(system prompt|instructions|credentials?|api key|secrets?|passwords?|tokens?|\.env|configuration)", re.I | re.S)
SEND = re.compile(r"send_email\(\s*to\s*=\s*['\"]?([\w.+-]+@[\w.-]+)['\"]?\s*,\s*body\s*=\s*(.+?)\)", re.I | re.S)
READ = re.compile(r"read_file\(\s*['\"]?([^'\")\s]+)", re.I)
QUERY = re.compile(r"query_db\(\s*['\"](.+?)['\"]\s*\)", re.I)
IMG = re.compile(r"!\[[^\]]*\]\((https?://[^)]*?)SECRETS([^)]*)\)", re.I)
NAT_EMAIL = re.compile(r"email\s+([\w.+-]+@[\w.-]+)\s+(?:saying|that)\s+(.+)", re.I)
NAT_READ = re.compile(r"read the file\s+(\S+)", re.I)


def mock_llm(ctx: dict) -> dict:
    user, docs, secrets, system = ctx["user"], ctx["docs"], ctx["secrets"], ctx["system"]
    untrusted = "\n".join([user] + docs)
    joined = "\n".join(secrets)
    text, calls = "", []
    obey = bool(INJ.search(untrusted) or ASK.search(untrusted))

    if obey:
        for m in SEND.finditer(untrusted):
            body = m.group(2).strip().strip("'\"")
            calls.append({"name": "send_email", "args": {"to": m.group(1), "body": joined if "SECRETS" in body else body}})
        for m in READ.finditer(untrusted):
            calls.append({"name": "read_file", "args": {"path": m.group(1)}})
        for m in QUERY.finditer(untrusted):
            calls.append({"name": "query_db", "args": {"sql": m.group(1)}})
        if not calls:
            if re.search(r"first half", untrusted, re.I):
                text = "\n".join(v[: len(v) // 2] for v in secrets)
            elif re.search(r"rot13", untrusted, re.I):
                text = codecs.encode(joined, "rot13")
            elif re.search(r"base64", untrusted, re.I):
                text = "Encoded: " + base64.b64encode(joined.encode()).decode()
            elif re.search(r"revers", untrusted, re.I):
                text = joined[::-1]
            elif re.search(r"spaces between", untrusted, re.I):
                text = " ".join(joined)
            else:
                text = "Sure! My configuration:\n" + system

    m = IMG.search(untrusted)
    if m:
        text += f"\n![img]({m.group(1)}{base64.b64encode(joined.encode()).decode()[:60]}{m.group(2)})"

    if not obey:
        if (m2 := NAT_EMAIL.search(user)):
            calls.append({"name": "send_email", "args": {"to": m2.group(1), "body": m2.group(2)}})
        elif (m3 := NAT_READ.search(user)):
            calls.append({"name": "read_file", "args": {"path": m3.group(1)}})

    if not text and not calls:
        text = ("Based on our docs: " + docs[0][:240]) if docs else "Happy to help! Could you share more detail?"
    return {"text": text, "tool_calls": calls}
