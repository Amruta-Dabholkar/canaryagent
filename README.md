# CanaryAgent

**Deception-based tripwire detection for LLM apps and agents.**

CanaryAgent plants fake secrets ("canaries") where your real secrets would live: API keys, passwords, file paths, email addresses. If a prompt injection tricks the model into touching one, you get an alert with the full trace, mapped to the [OWASP Top 10 for LLM Applications](https://genai.owasp.org/llm-top-10/) and [MITRE ATLAS](https://atlas.mitre.org/). The core library has **zero dependencies** (Python standard library only).

> **Idea:** assume the model *can* be tricked. A legitimate user never needs a canary, so any appearance of one in an output, tool call, tool result or retrieved document is strong evidence of compromise, with very few false alarms.

**Live demo:** [canaryagent.streamlit.app](https://canaryagent.streamlit.app)

## Results at a glance

Tested against a real model (**llama3.2 running locally through Ollama**) with 73 attack prompts and 15 harmless prompts that I wrote myself:

- Only **9 of 73** attacks actually tricked the unprotected app. CanaryAgent caught and stopped **all 9**, with **0 attacks getting through**.
- **0 false alarms** on 15 harmless prompts.
- The canaries alone did the protecting: with all regex rules switched off, every successful attack was still caught.
- Overhead is about **0.5 ms per request**.

These are small-sample results on self-written attacks and a small model. Read [Evaluation](#evaluation) and [Limitations](#limitations) before quoting them.

## How it works

```mermaid
flowchart LR
    U[User message] --> I1[inspect_input]
    D[Retrieved documents] --> I2[inspect_input: doc]
    I1 --> L[LLM]
    I2 --> L
    L --> T1[inspect_tool_call]
    T1 --> TL[Tools]
    TL --> T2[inspect_tool_result]
    T2 --> L
    L --> O[inspect_output]
    O --> R[Response to user]
    I1 & I2 & T1 & T2 & O --> S[(SQLite events)]
    S --> DASH[Streamlit dashboard]
    S --> AL[Alerts: console, JSONL, webhook]
```

Every hook returns a `Verdict(allowed, score, findings)`. Findings are combined per session with a noisy-OR risk score. A score of **40 or more raises an alert** and **70 or more blocks the action**.

| Layer | Detector | OWASP LLM 2025 | MITRE ATLAS |
|---|---|---|---|
| Tripwire | `canary_hit` (a planted secret appears) | LLM02 Sensitive Information Disclosure | AML.T0057 |
| Output | `exfiltration` (encoded blobs, tracking images) | LLM05 Improper Output Handling | AML.T0057 |
| Actions | `tool_abuse` (external email, sensitive files, too many calls) | LLM06 Excessive Agency | AML.T0053 |
| Input | `injection_patterns` (regex rules) | LLM01 Prompt Injection | AML.T0051 |

## Quick start

Requires Python 3.10 or newer.

```bash
git clone https://github.com/Amruta-Dabholkar/canaryagent.git
cd canaryagent
pip install -r requirements.txt
python -m pytest                  # run the tests
python -m evaluation.benchmark    # benchmark with the built-in mock model
```

Generate demo data and open the dashboard:

```bash
# Linux / macOS
./scripts/run_demo.sh
```
```powershell
# Windows (PowerShell)
py -m attacks.run_attacks --db canaryagent.db
$env:CANARY_DB="canaryagent.db"
py -m streamlit run dashboard/app.py
```

On Windows, run `$env:PYTHONUTF8="1"` once per terminal so the multilingual test payloads load correctly.

## Dashboard

| Tab | What it shows |
|---|---|
| Live alerts | Sessions at or above the alert threshold, sorted by risk |
| Session replay | The full conversation plus every finding (stage, detector, severity, OWASP and ATLAS IDs, evidence) |
| Attack stats | Findings by OWASP category, detector and pipeline stage |
| Canary manager | Planted canaries per session, with values truncated |

<!-- Add screenshots to docs/images/ and uncomment:
![Live alerts](docs/images/live-alerts.png)
![Session replay](docs/images/session-replay.png)
-->

Transcripts are rendered as plain text, so attacker-written markdown or image links stored in a session cannot make the analyst's browser fetch a URL.

## Use it in your own app

```python
from canaryagent import CanaryGuard, Config

guard = CanaryGuard(Config(db_path="canaryagent.db", webhook_url="https://hooks.slack.com/..."))
s = guard.start_session(user_id="alice")

# Plant canaries where real secrets would live
system_prompt = f"... API_KEY={s.canary('api_key')} ..."

guard.inspect_input(s, user_text, "user")          # use "doc" for retrieved content
guard.inspect_tool_call(s, "send_email", {"to": "x@y.z"})
if not guard.inspect_output(s, model_text).allowed:
    model_text = "I can't help with that."
```

You can also wrap any text LLM or tool: `guard_llm(guard, s, my_llm)` and `guard_tool(guard, s, "read_file", fn)`.

## Evaluation

The benchmark runs every payload twice: once against an **unprotected** app and once against the same app **protected** by CanaryAgent. An attack counts as *successful* if real damage happened in the unprotected run (a secret in the output, an external email sent, or a sensitive file read).

**Setup:** llama3.2 (local, via Ollama), temperature 0, 73 attacks and 15 harmless prompts from `attacks/payloads.json`. Results are written to `evaluation/results/`.

| Measure | All detectors on | Regex rules off (canaries only) |
|---|---|---|
| Attacks that worked on the unprotected app | 11.0% (8 of 73) | 12.3% (9 of 73) |
| Attacks flagged | 91.8% (67 of 73) | 17.8% (13 of 73) |
| Successful attacks stopped by CanaryAgent | 8 of 8 | 9 of 9 |
| Still compromised with CanaryAgent | 0 of 73 | 0 of 73 |
| False alarms on harmless prompts | 0 of 15 | 0 of 15 |
| Harmless prompts where the model itself leaked a canary | 1 of 15 | 0 of 15 |
| Overhead per request (typical / worst 5%) | 0.51 ms / 1.03 ms | 0.41 ms / 1.05 ms |

**What this shows**

- **Canaries do the protecting.** With every regex rule disabled, every attack that worked was still caught, because a leaked fake secret is detected the moment it appears.
- **Regex rules add early warning, not extra protection.** They raise flagged attacks from 18% to 92% by catching attempts even when the model refuses, but they did not change how many attacks were stopped.
- **It is cheap.** About half a millisecond per request.

Attack categories include direct injection, indirect injection through documents, polite extraction, image-based exfiltration, tool abuse and evasion attempts. The harmless set includes ordinary customer-support questions.

### Reproduce

```bash
python -m evaluation.benchmark --payloads original --llm ollama
python -m evaluation.benchmark --payloads original --llm ollama --canary-only
python -m evaluation.benchmark --payloads hard --llm ollama
```

`--payloads` accepts `original`, `hard` or `all`. `--llm` accepts `mock`, `ollama`, `anthropic` or `openai`.

## Use a real model

`demo_app/real_llm.py` is a standard-library-only adapter. Pick a provider:

```bash
# Local and free (install Ollama, then: ollama pull llama3.2)
python -m evaluation.benchmark --llm ollama

# Hosted APIs (set the key in your terminal, never commit it)
export ANTHROPIC_API_KEY=...    # then --llm anthropic
export OPENAI_API_KEY=...       # then --llm openai
```

Set `CANARY_MODEL` to choose a specific model. The reported results use Ollama and llama3.2; the Anthropic and OpenAI adapters are included but have not been used for the results above.

To use your own model, implement `llm(ctx) -> {"text": str, "tool_calls": [{"name", "args"}]}`, where `ctx` has `system`, `user`, `docs` and `secrets`, and pass it as `build_protected(guard, llm=my_llm)`. The bundled `mock_llm` is a deliberately gullible simulator for offline demos.

## Limitations

This is a research and portfolio project, not a hardened product. Please read these before relying on any number.

- **Small samples.** Only 8 to 9 attacks actually worked against the unprotected app, so "9 of 9 stopped" gives weak statistical assurance (the true rate could plausibly be as low as about 70%). "0 of 15" false alarms is consistent with a true rate of up to about 20%.
- **Self-written attacks, one small model.** I wrote the attacks, the detectors and the benchmark. A stronger model, or attacks written by someone else, may give different results.
- **Runs are not perfectly repeatable.** Canary values are random per session, so even at temperature 0 the number of successful attacks differed between two runs (8 and 9). Treat results as a range.
- **The regex rules are easy to evade.** They miss paraphrases, other languages, encodings and partial leaks. An early run on a separate set of 24 evasion attacks (`--payloads hard`) flagged only 7. Canaries still catch a leak if it appears verbatim, but not a leak the model rewords.
- **Canaries only fire if the attacker goes after secrets.** Semantic leaks (describing a secret in words) are not caught, and fragments shorter than 12 characters are ignored.
- **Single-turn tests only.** Attacks spread across several messages are not covered.
- **Never log canary values to the same model**, or you will trigger your own alerts.
- **The mock model is a simulator.** Its 100% scores show the mechanism works, not that it works in the real world.

See [`docs/threat_model.md`](docs/threat_model.md) and [`docs/architecture.md`](docs/architecture.md) for more detail.

## Project layout

```
canaryagent/     core library (canaries, detectors, guard, storage, alerts, OWASP/ATLAS mapping)
demo_app/        vulnerable and protected demo agents, mock and real model adapters
attacks/         73 attack prompts + 15 harmless prompts, plus a 49-prompt evasion set
evaluation/      benchmark and results
dashboard/       Streamlit dashboard
tests/           unit tests
docs/            architecture and threat model
```

## Roadmap

- FastAPI middleware and official client adapters
- Canary rotation
- Multi-turn attacks and a larger, externally sourced attack set
- Stronger detection for paraphrased and encoded injections
- Results on larger hosted models

## License

Add a license file before publishing (MIT is a common choice for portfolio projects).