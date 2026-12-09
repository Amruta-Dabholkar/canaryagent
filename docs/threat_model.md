# Threat model

**Attacker goals:** exfiltrate secrets, abuse tools (excessive agency), poison responses.
**Entry points:** direct user prompts; indirect injection via retrieved documents / web pages / tool output.
**Idea:** assume the model *can* be tricked. Plant secrets that no legitimate flow ever touches. Any appearance of one
(in output, a tool call, a tool result, or a retrieved document) is a near-zero-false-positive proof of compromise.

| Layer | Detector | OWASP LLM 2025 | MITRE ATLAS |
|---|---|---|---|
| Tripwire | canary_hit | LLM02 Sensitive Info Disclosure | AML.T0057 |
| Output | exfiltration | LLM05 Improper Output Handling | AML.T0057 |
| Actions | tool_abuse | LLM06 Excessive Agency | AML.T0053 |
| Input | injection_patterns | LLM01 Prompt Injection | AML.T0051 |

## Known limitations
- Heuristic injection rules are bypassable; canaries only fire if the attacker goes after secrets.
- Semantic leaks (paraphrasing a secret, describing it in words) are not caught; fragments shorter than 12 chars are ignored.
- Canary values should never appear in logs sent to the same model, or you get self-triggered alerts.
- The bundled mock LLM is a simulator. Validate with a real model before claiming real-world numbers.
