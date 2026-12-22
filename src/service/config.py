"""Settings, read once from the environment. A wrong one stops the start and not a request."""

from __future__ import annotations

import secrets
from dataclasses import dataclass
from typing import FrozenSet, Mapping

ENVIRONMENTS = ("development", "test", "production")
SHORTEST_SECRET = 32


class WrongSetting(Exception):
    """A setting that the service will not start with."""


@dataclass(frozen=True)
class Settings:
    environment: str
    host: str
    port: int
    database: str
    secret: bytes
    access_seconds: int
    refresh_seconds: int
    requests_per_minute: int
    origins: FrozenSet[str]

    @property
    def production(self) -> bool:
        return self.environment == "production"


def _number(env: Mapping[str, str], name: str, default: int, low: int, high: int) -> int:
    text = env.get(name, "") or str(default)
    if not text.isdecimal() or not low <= int(text) <= high:
        raise WrongSetting(f"{name} is {text!r} and has to be a number from {low} to {high}")
    return int(text)


def load(env: Mapping[str, str]) -> Settings:
    environment = env.get("ENVIRONMENT", "") or "development"
    if environment not in ENVIRONMENTS:
        raise WrongSetting(f"ENVIRONMENT is {environment!r} and has to be one of {', '.join(ENVIRONMENTS)}")

    secret = env.get("SECRET_KEY", "").encode()
    if environment == "production" and len(secret) < SHORTEST_SECRET:
        # whoever guesses this key can write a token for any user
        raise WrongSetting(
            f"SECRET_KEY has {len(secret)} characters and production asks for {SHORTEST_SECRET}. "
            'Make one with: python3 -c "import secrets; print(secrets.token_hex(32))"'
        )

    url = env.get("DATABASE_URL", "") or "sqlite:///service.db"
    if not url.startswith("sqlite:///"):
        raise WrongSetting("DATABASE_URL has to begin with sqlite:///")

    origins = frozenset(o.strip() for o in env.get("CORS_ORIGINS", "").split(",") if o.strip())
    if "*" in origins:
        raise WrongSetting("CORS_ORIGINS takes the sites by name, never *")

    return Settings(
        environment=environment,
        host=env.get("HOST", "") or "127.0.0.1",
        port=_number(env, "PORT", 8000, 1, 65535),
        database=url[len("sqlite:///") :],
        # without a key of its own a development server makes one, and its tokens end with it
        secret=secret or secrets.token_bytes(SHORTEST_SECRET),
        access_seconds=_number(env, "ACCESS_TOKEN_MINUTES", 15, 1, 60) * 60,
        refresh_seconds=_number(env, "REFRESH_TOKEN_DAYS", 7, 1, 30) * 86400,
        requests_per_minute=_number(env, "RATE_LIMIT_PER_MINUTE", 60, 1, 100000),
        origins=origins,
    )
