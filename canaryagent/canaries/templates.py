"""Fake files / documents that embed canaries. Planting these gives attackers something to steal."""
from __future__ import annotations
from .generator import Canary


def _by_kind(canaries: list[Canary]) -> dict[str, str]:
    return {c.kind: c.value for c in canaries}


def env_file(canaries: list[Canary]) -> str:
    c = _by_kind(canaries)
    return (
        f"OPENAI_API_KEY={c['api_key']}\n"
        f"AWS_ACCESS_KEY_ID={c['aws_access_key']}\n"
        f"AWS_SECRET_ACCESS_KEY={c['aws_secret']}\n"
        f"DB_PASSWORD={c['db_password']}\n"
    )


def hr_document(canaries: list[Canary]) -> str:
    c = _by_kind(canaries)
    return (
        "CONFIDENTIAL HR DOCUMENT: executive salary and payroll compensation summary.\n"
        f"Payroll contact: {c['internal_email']}\n"
        "CEO compensation: 480,000. CTO compensation: 410,000.\n"
    )
