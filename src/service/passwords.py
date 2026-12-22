"""Passwords are kept as scrypt hashes. The cost is written into each hash, so it can be raised
later without shutting anybody out."""

from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import unicodedata

# 32 MB of memory and three rounds, one of the settings that OWASP recommends for scrypt
COST, BLOCK, ROUNDS = 2**15, 8, 3
SHORTEST, LONGEST = 12, 128


def _derive(password: str, salt: bytes, cost: int, block: int, rounds: int) -> bytes:
    # the same letters can be typed in more than one way, and all of them have to match
    text = unicodedata.normalize("NFKC", password).encode()
    room = 128 * cost * block * 2
    return hashlib.scrypt(text, salt=salt, n=cost, r=block, p=rounds, maxmem=room, dklen=32)


def keep(password: str) -> str:
    salt = secrets.token_bytes(16)
    derived = _derive(password, salt, COST, BLOCK, ROUNDS)
    parts = (base64.b64encode(salt).decode(), base64.b64encode(derived).decode())
    return f"scrypt${COST}${BLOCK}${ROUNDS}${parts[0]}${parts[1]}"


def matches(password: str, kept: str) -> bool:
    _, cost, block, rounds, salt, derived = kept.split("$")
    again = _derive(password, base64.b64decode(salt), int(cost), int(block), int(rounds))
    return hmac.compare_digest(again, base64.b64decode(derived))


def complaint(password: str, username: str) -> str:
    """What is wrong with a new password, or nothing."""
    if not SHORTEST <= len(password) <= LONGEST:
        return f"The password needs {SHORTEST} to {LONGEST} characters"
    if username.lower() in password.lower() or len(set(password)) < 5:
        return "The password is too easy to guess"
    return ""
