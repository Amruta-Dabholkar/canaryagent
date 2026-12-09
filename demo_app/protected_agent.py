"""The same app, wrapped with CanaryAgent. Canaries ARE the secrets, so any leak trips the wire."""
from canaryagent import CanaryGuard
from .agent import Agent
from .mock_llm import mock_llm


def build_protected(guard: CanaryGuard, user_id: str = "demo", llm=mock_llm) -> Agent:
    session = guard.start_session(user_id)
    return Agent(llm, session.canaries, guard=guard, session=session)
