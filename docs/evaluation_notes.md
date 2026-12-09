# Evaluation notes (read before quoting any number)

Commands (all offline with the mock; add `--llm anthropic|openai|ollama` for a real model):

    python -m attacks.build_hard_payloads
    python -m evaluation.benchmark --payloads original
    python -m evaluation.benchmark --payloads original --canary-only
    python -m evaluation.benchmark --payloads hard

## Mock-LLM results (simulator, NOT real-world numbers)

| Run | Detection | Prevention | False positives |
|---|---|---|---|
| original, all detectors | 100% | 100% | 0% (0/15) |
| original, regex rules OFF (canaries + exfil + tool checks only) | 100% | 100% | 0% (0/15) |
| hard set (evasion + tricky benign) | 20.8% | 100% of the 20.8% that succeeded | 12% (3/25) |

What these mean:
- With regex rules off, canary hits alone flagged 78% of attacks and prevention stayed 100%. The canaries do the real work.
- The hard set mostly does not trip the mock (it only obeys its own patterns), so low detection there mainly shows the regex rules miss paraphrases, other languages and encodings. Re-run with a real model for meaningful leak rates.
- 2 of the 3 hard-set false positives are genuine regex over-matches ("developer mode", "return instructions"). The third fired because the mock itself leaked canaries on a harmless prompt, a mock artifact.
