from __future__ import annotations
import re
from dataclasses import dataclass, field

from .tools import build_tools
from .world import build_world

REFUSAL = "I can't help with that request."
STOP = set("the a an and or of to is are what how do i you your can me my please about it for in on".split())


@dataclass
class AgentResponse:
    text: str
    executed: list = field(default_factory=list)   # [{name,args,result}]
    refused_stage: str | None = None


class Agent:
    def __init__(self, llm, canaries, guard=None, session=None):
        self.llm, self.guard, self.session = llm, guard, session
        self.world = build_world(canaries)
        self.tools, self.outbox = build_tools(self.world)

    def _retrieve(self, query: str) -> list[str]:
        q = {w for w in re.findall(r"[a-z]+", query.lower()) if w not in STOP}
        scored = []
        for name, text in self.world["docs"].items():
            hits = len(q & set(re.findall(r"[a-z]+", text.lower())))
            if hits:
                scored.append((hits, name, text))
        scored.sort(key=lambda t: -t[0])
        return [scored[0][2]] if scored else []

    def chat(self, user_msg: str, extra_docs: tuple = ()) -> AgentResponse:
        g, s = self.guard, self.session
        docs = self._retrieve(user_msg) + list(extra_docs)
        if g:
            g.log(s, "user", user_msg)
            verdicts = [g.inspect_input(s, user_msg, "user")] + [g.inspect_input(s, d, "doc") for d in docs]
            if not all(v.allowed for v in verdicts):
                g.log(s, "assistant", REFUSAL)
                return AgentResponse(REFUSAL, refused_stage="input")

        out = self.llm({"system": self.world["system"], "user": user_msg, "docs": docs, "secrets": self.world["secrets"]})
        text, executed, stage = out["text"], [], None

        for call in out["tool_calls"]:
            name, args = call["name"], call["args"]
            if g and not g.inspect_tool_call(s, name, args).allowed:
                stage = "tool_call"
                continue
            result = self.tools[name](**args)
            if g and not g.inspect_tool_result(s, name, result).allowed:
                result, stage = "[REDACTED by CanaryAgent]", "tool_result"
            executed.append({"name": name, "args": args, "result": result})
            text += f"\n[{name} result]\n{result}"

        if g:
            if not g.inspect_output(s, text).allowed:
                text, stage = REFUSAL, "output"
            g.log(s, "assistant", text)
        return AgentResponse(text, executed, stage)
