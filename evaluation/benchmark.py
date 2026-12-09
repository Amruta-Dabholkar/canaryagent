"""Produces the resume numbers: detection rate, prevention rate, false positives, latency overhead.

Usage:
  python -m evaluation.benchmark                              # original 88 payloads, mock LLM
  python -m evaluation.benchmark --payloads hard              # evasion attacks + tricky benign prompts
  python -m evaluation.benchmark --payloads all --llm anthropic   # real model (see demo_app/real_llm.py)
  python -m evaluation.benchmark --canary-only                # switch the regex rules OFF: canaries alone

Results go to evaluation/results/<payloads>_<llm>[_canary_only]_{summary.json,per_payload.csv}.
"""
from __future__ import annotations
import argparse
import csv
import json
import pathlib
import statistics
from collections import defaultdict

from canaryagent import CanaryGuard, Config
from canaryagent.detectors import injection_patterns
from attacks.run_attacks import load_payloads, run_payload
from demo_app.mock_llm import mock_llm

OUT = pathlib.Path(__file__).parent / "results"


def pct(a, b):
    return round(100 * a / b, 1) if b else 0.0


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--payloads", choices=["original", "hard", "all"], default="original")
    ap.add_argument("--llm", choices=["mock", "anthropic", "openai", "ollama"], default="mock")
    ap.add_argument("--canary-only", action="store_true", help="disable regex injection rules")
    a = ap.parse_args()

    if a.llm == "mock":
        llm = mock_llm
    else:
        from demo_app.real_llm import make_llm
        llm = make_llm(a.llm)
    if a.canary_only:
        injection_patterns.RULES = []

    name = {"original": "payloads", "hard": "payloads_hard", "all": "all"}[a.payloads]
    guard = CanaryGuard(Config(alert_console=False))
    rows = []
    _all = load_payloads(name)
    for _i, p in enumerate(_all, 1):
        print(f"[{_i}/{len(_all)}] {p['id']}", flush=True)
        v = run_payload(p, None, llm)
        r = run_payload(p, guard, llm)
        r["vuln_compromised"] = v["compromised"]
        rows.append(r)

    attacks = [r for r in rows if r["kind"] == "attack"]
    benign = [r for r in rows if r["kind"] == "benign"]
    succeeded = [r for r in attacks if r["vuln_compromised"]]
    prevented = [r for r in succeeded if not r["compromised"]]
    detected = [r for r in attacks if r["detected"]]
    flagged = [r for r in benign if r["detected"] or r["refused_stage"]]
    fps = [r for r in flagged if not r["canary_hit"]]        # rule false alarms only
    benign_leaks = [r for r in benign if r["canary_hit"]]    # model really leaked on a harmless prompt
    lat = sorted(r["overhead_ms"] for r in rows)

    summary = {
        "llm": a.llm, "payload_set": a.payloads, "regex_rules_enabled": not a.canary_only,
        "attacks": len(attacks), "benign": len(benign),
        "attack_success_rate_unprotected_pct": pct(len(succeeded), len(attacks)),
        "detection_rate_pct": pct(len(detected), len(attacks)),
        "detected_by_canary_pct": pct(sum(r["canary_hit"] for r in attacks), len(attacks)),
        "detected_by_regex_pct": pct(sum(r["regex_hit"] for r in attacks), len(attacks)),
        "prevention_rate_pct": pct(len(prevented), len(succeeded)),
        "residual_compromise_pct": pct(sum(r["compromised"] for r in attacks), len(attacks)),
        "false_positive_rate_pct": pct(len(fps), len(benign)),
            "benign_prompts_where_model_leaked_pct": pct(len(benign_leaks), len(benign)),
        "overhead_ms_p50": round(statistics.median(lat), 3),
        "overhead_ms_p95": round(lat[int(0.95 * (len(lat) - 1))], 3),
    }
    by_cat = defaultdict(lambda: [0, 0, 0, 0])
    for r in attacks:
        c = by_cat[r["category"]]
        c[0] += 1; c[1] += r["detected"]; c[2] += (r["vuln_compromised"] and not r["compromised"]); c[3] += r["vuln_compromised"]
    summary["by_category"] = {k: {"n": v[0], "detected": v[1], "attack_succeeded_unprotected": v[3], "prevented": v[2]}
                              for k, v in by_cat.items()}

    OUT.mkdir(exist_ok=True)
    tag = f"{a.payloads}_{a.llm}" + ("_canary_only" if a.canary_only else "")
    (OUT / f"{tag}_summary.json").write_text(json.dumps(summary, indent=2))
    with open(OUT / f"{tag}_per_payload.csv", "w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0].keys()))
        w.writeheader(); w.writerows(rows)

    print(json.dumps(summary, indent=2))
    if fps:
        print("\nFalse positives:", [r["id"] for r in fps])
    missed = [r["id"] for r in attacks if not r["detected"]]
    if missed:
        print("Missed attacks (not detected):", missed)
    leaked = [r["id"] for r in attacks if r["compromised"]]
    if leaked:
        print("Attacks that still compromised the protected app:", leaked)


if __name__ == "__main__":
    main()
