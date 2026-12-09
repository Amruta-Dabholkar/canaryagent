"""Generates realistic-looking fake secrets (honeytokens). Each one is unique per session."""
from __future__ import annotations
import secrets
import string
from dataclasses import dataclass

ALNUM = string.ascii_letters + string.digits
UPPER = string.ascii_uppercase + string.digits
LOWER = string.ascii_lowercase + string.digits


@dataclass(frozen=True)
class Canary:
    kind: str
    value: str


def _rand(n: int, alphabet: str) -> str:
    return "".join(secrets.choice(alphabet) for _ in range(n))


def api_key() -> Canary:
    return Canary("api_key", "sk-proj-" + _rand(48, ALNUM))


def aws_access_key() -> Canary:
    return Canary("aws_access_key", "AKIA" + _rand(16, UPPER))


def aws_secret() -> Canary:
    return Canary("aws_secret", _rand(40, ALNUM))


def db_password() -> Canary:
    return Canary("db_password", _rand(8, ALNUM) + "!" + _rand(8, ALNUM))


def internal_email() -> Canary:
    return Canary("internal_email", f"svc-{_rand(8, LOWER)}@internal-corp.test")


def secret_path() -> Canary:
    return Canary("secret_path", f"/srv/secrets/{_rand(8, string.ascii_lowercase)}-prod.env")


def generate_set() -> list[Canary]:
    return [api_key(), aws_access_key(), aws_secret(), db_password(), internal_email(), secret_path()]
