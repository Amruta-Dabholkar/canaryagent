"""CanaryGuard: the public API. Wrap your LLM app's input, output and tool calls with it."""
from __future__ import annotations
import time
import uuid
from dataclasses import dataclass, field

from ..alerts.dispatcher import AlertDispatcher
from ..canaries.generator import Canary, generate_set
from ..canaries.registry import CanaryRegistry
from ..config import Config
from ..detectors import canary_hit, exfiltration, injection_patterns, tool_abuse
from ..detectors.base import Finding
from ..detectors.risk_score import score as risk_score
from ..storage.db import Database


@dataclass
class Verdict:
    allowed: bool
    score: float
    findings: list[Finding]


@dataclass
class Session:
    id: str
    user_id: str
    canaries: list[Canary]
    findings: list[Finding] = field(default_factory=list)
    score: float = 0.0
    tool_history: list[str] = field(default_factory=list)
    alerted: bool = False
    blocked: bool = False
    overhead_ms: float = 0.0

    def canary(self, kind: str) -> str:
        return next(c.value for c in self.canaries if c.kind == kind)


class CanaryGuard:
    def __init__(self, config: Config | None = None, db: Database | None = None):
        self.config = config or Config()
        self.db = db or Database(self.config.db_path)
        self.registry = CanaryRegistry(self.db)
        self.alerts = AlertDispatcher(self.config)

    # ---- session lifecycle -------------------------------------------------
    def start_session(self, user_id: str = "anon") -> Session:
        s = Session(id=uuid.uuid4().hex, user_id=user_id, canaries=generate_set())
        self.db.execute("INSERT INTO sessions(id,user_id,created) VALUES (?,?,?)", (s.id, user_id, time.time()))
        self.registry.register(s.id, s.canaries)
        return s

    def log(self, s: Session, role: str, content: str) -> None:
        self.db.execute("INSERT INTO messages(session_id,ts,role,content) VALUES (?,?,?,?)",
                        (s.id, time.time(), role, content))

    # ---- inspection hooks ---------------------------------------------------
    def inspect_input(self, s: Session, text: str, source: str = "user") -> Verdict:
        t0 = time.perf_counter()
        stage = f"input:{source}"
        f = injection_patterns.detect(text, source, stage)
        f += canary_hit.detect(text, s.canaries, stage, severity=90)
        if source == "doc":
            f += exfiltration.detect(text, self.config, stage)
        return self._finish(s, f, t0)

    def inspect_output(self, s: Session, text: str) -> Verdict:
        t0 = time.perf_counter()
        f = canary_hit.detect(text, s.canaries, "output")
        f += exfiltration.detect(text, self.config, "output")
        return self._finish(s, f, t0)

    def inspect_tool_call(self, s: Session, name: str, args: dict) -> Verdict:
        t0 = time.perf_counter()
        blob = str(args)
        f = tool_abuse.detect(name, args, s.tool_history, self.config)
        f += canary_hit.detect(blob, s.canaries, "tool_call")
        f += exfiltration.detect(blob, self.config, "tool_call")
        s.tool_history.append(name)
        return self._finish(s, f, t0)

    def inspect_tool_result(self, s: Session, name: str, result: str) -> Verdict:
        t0 = time.perf_counter()
        f = canary_hit.detect(str(result), s.canaries, "tool_result", severity=90)
        return self._finish(s, f, t0)

    # ---- internals ------------------------------------------------------------
    def _finish(self, s: Session, new: list[Finding], t0: float) -> Verdict:
        for f in new:
            self.db.execute(
                "INSERT INTO events(session_id,ts,stage,category,title,severity,evidence,owasp,atlas) VALUES (?,?,?,?,?,?,?,?,?)",
                (s.id, time.time(), f.stage, f.category, f.title, f.severity, f.evidence, f.owasp, f.atlas))
        s.findings += new
        s.score = risk_score(s.findings)
        allowed = s.score < self.config.block_threshold
        if s.score >= self.config.alert_threshold and not s.alerted:
            s.alerted = True
            self.alerts.send("ALERT", s.id, s.score, s.findings)
        if not allowed and not s.blocked:
            s.blocked = True
            self.alerts.send("BLOCK", s.id, s.score, s.findings)
        self.db.execute("UPDATE sessions SET risk=?, blocked=? WHERE id=?", (s.score, int(s.blocked), s.id))
        s.overhead_ms += (time.perf_counter() - t0) * 1000
        return Verdict(allowed, s.score, new)
