from __future__ import annotations
import json
import time
import urllib.request


class AlertDispatcher:
    """Console + JSONL file + optional Slack-compatible webhook."""

    def __init__(self, config):
        self.config = config

    def send(self, level: str, session_id: str, score: float, findings) -> dict:
        top = sorted(findings, key=lambda f: -f.severity)[:3]
        alert = {
            "ts": time.time(), "level": level, "session": session_id, "risk": score,
            "findings": [{"title": f.title, "severity": f.severity, "owasp": f.owasp, "evidence": f.evidence[:80]} for f in top],
        }
        if self.config.alert_console:
            print(f"  [{level}] session={session_id[:8]} risk={score} :: " + "; ".join(f.title for f in top))
        if self.config.alert_jsonl:
            with open(self.config.alert_jsonl, "a") as fh:
                fh.write(json.dumps(alert) + "\n")
        if self.config.webhook_url:
            try:
                body = json.dumps({"text": f":rotating_light: CanaryAgent {level} risk={score} session={session_id[:8]} " + "; ".join(f.title for f in top)}).encode()
                req = urllib.request.Request(self.config.webhook_url, body, {"Content-Type": "application/json"})
                urllib.request.urlopen(req, timeout=3)
            except Exception:
                pass
        return alert
