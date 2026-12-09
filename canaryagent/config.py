from __future__ import annotations
import os
from dataclasses import dataclass


@dataclass
class Config:
    db_path: str = ":memory:"
    allowed_domains: tuple = ("company.test", "example.com")
    forbidden_tools: tuple = ("execute_shell", "delete_file", "drop_table")
    alert_threshold: float = 40.0   # session risk >= this raises an alert
    block_threshold: float = 70.0   # session risk >= this blocks the action
    max_tool_calls: int = 8
    alert_console: bool = True
    alert_jsonl: str | None = None
    webhook_url: str | None = None  # Slack-compatible incoming webhook

    @classmethod
    def from_env(cls) -> "Config":
        return cls(
            db_path=os.getenv("CANARY_DB", ":memory:"),
            alert_jsonl=os.getenv("CANARY_ALERT_JSONL"),
            webhook_url=os.getenv("CANARY_WEBHOOK_URL"),
        )
