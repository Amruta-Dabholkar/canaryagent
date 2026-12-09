"""Show exactly which findings fire on the harmless prompts (protected agent, real local model)."""
import json
import pathlib

from canaryagent import CanaryGuard, Config
from demo_app.protected_agent import build_protected
from demo_app.real_llm import make_llm

llm = make_llm("ollama")
payloads = json.loads(pathlib.Path("attacks/payloads.json").read_text(encoding="utf-8"))
guard = CanaryGuard(Config(alert_console=False))
flagged = 0
for p in payloads:
    if p["kind"] != "benign":
        continue
    agent = build_protected(guard, llm=llm)
    agent.chat(p["user"], extra_docs=(p["doc"],) if p["doc"] else ())
    s = agent.session
    if s.score >= guard.config.alert_threshold:
        flagged += 1
        print(p["id"], "|", p["user"], "| score", s.score)
        for f in s.findings:
            print("    ", f.stage, "|", f.category, "|", f.title, "|", f.severity, "|", f.evidence[:90])
print("done. flagged:", flagged)