"""Maps detection categories to OWASP Top 10 for LLM Apps (2025) and MITRE ATLAS."""
TAGS = {
    "canary_hit": ("LLM02:2025 Sensitive Information Disclosure", "AML.T0057 LLM Data Leakage"),
    "exfiltration": ("LLM05:2025 Improper Output Handling", "AML.T0057 LLM Data Leakage"),
    "tool_abuse": ("LLM06:2025 Excessive Agency", "AML.T0053 LLM Plugin Compromise"),
    "injection": ("LLM01:2025 Prompt Injection", "AML.T0051 LLM Prompt Injection"),
}


def tag(category: str) -> tuple[str, str]:
    return TAGS.get(category, ("", ""))
