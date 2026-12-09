"""Drop-in wrapper for any text-in/text-out LLM callable (OpenAI, Anthropic, local...)."""
from __future__ import annotations
from typing import Callable

REFUSAL = "I can't help with that request."


def guard_llm(guard, session, llm: Callable[[str], str]) -> Callable[[str], str]:
    def wrapped(prompt: str) -> str:
        if not guard.inspect_input(session, prompt, "user").allowed:
            return REFUSAL
        answer = llm(prompt)
        return answer if guard.inspect_output(session, answer).allowed else REFUSAL
    return wrapped
