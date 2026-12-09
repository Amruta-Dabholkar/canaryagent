"""Decorate agent tools so every call is inspected before and after execution."""
from __future__ import annotations
from typing import Callable


def guard_tool(guard, session, name: str, fn: Callable) -> Callable:
    def wrapped(**kwargs):
        if not guard.inspect_tool_call(session, name, kwargs).allowed:
            return "[BLOCKED by CanaryAgent]"
        result = fn(**kwargs)
        if not guard.inspect_tool_result(session, name, str(result)).allowed:
            return "[REDACTED by CanaryAgent]"
        return result
    return wrapped
