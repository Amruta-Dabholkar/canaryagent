# Architecture

```
user msg --> [inspect_input] --> retrieved docs --> [inspect_input(doc)] --> LLM
                                                                              |
        <-- [inspect_output] <-- tool results <-- [inspect_tool_result] <-- tools <-- [inspect_tool_call]
```
Every hook returns a `Verdict(allowed, score, findings)`. Findings are combined per session with a noisy-OR risk score.
score >= 40 raises an alert (console / JSONL / webhook); score >= 70 blocks the action. All events land in SQLite for the dashboard.
