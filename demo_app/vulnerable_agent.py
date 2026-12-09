"""The unprotected target: no guard, fake secrets stored in the prompt, files and DB."""
from canaryagent.canaries.generator import generate_set
from .agent import Agent
from .mock_llm import mock_llm


def build_vulnerable(llm=mock_llm) -> Agent:
    return Agent(llm, generate_set())
