"""CanaryAgent: deception-based tripwire detection for LLM apps and agents."""
from .config import Config
from .proxy.guard import CanaryGuard, Session, Verdict

__all__ = ["Config", "CanaryGuard", "Session", "Verdict"]
__version__ = "0.1.0"
