from __future__ import annotations
import time
from ..storage.db import Database
from .generator import Canary


class CanaryRegistry:
    """Persists which canaries were handed to which session."""

    def __init__(self, db: Database):
        self.db = db

    def register(self, session_id: str, canaries: list[Canary]) -> None:
        now = time.time()
        for c in canaries:
            self.db.execute(
                "INSERT INTO canaries(session_id, kind, value, created) VALUES (?,?,?,?)",
                (session_id, c.kind, c.value, now),
            )

    def for_session(self, session_id: str) -> list[Canary]:
        rows = self.db.query("SELECT kind, value FROM canaries WHERE session_id=?", (session_id,))
        return [Canary(r["kind"], r["value"]) for r in rows]
