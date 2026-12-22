"""The access token, a JWT signed with HMAC and SHA-256.

The service reads only tokens it wrote itself, so their first part is always the same text and
is compared with it. A token that says "alg": "none", or names another algorithm or a key of its
own, is turned away before anything in it is looked at.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
from typing import Any, Dict

ISSUER = "secure-api-service"


class BadToken(Exception):
    """Not a token of this service, or not any more."""


def _encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _decode(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


HEADER = _encode(b'{"alg":"HS256","typ":"JWT"}')


def _sign(text: str, secret: bytes) -> str:
    return _encode(hmac.new(secret, text.encode(), hashlib.sha256).digest())


def write(user: str, session: str, secret: bytes, seconds: int, now: float) -> str:
    claims = {"iss": ISSUER, "sub": user, "sid": session, "iat": int(now), "exp": int(now) + seconds}
    body = f"{HEADER}.{_encode(json.dumps(claims, separators=(',', ':')).encode())}"
    return f"{body}.{_sign(body, secret)}"


def read(token: str, secret: bytes, now: float) -> Dict[str, Any]:
    parts = token.split(".")
    if len(parts) != 3 or not token.isascii() or parts[0] != HEADER:
        raise BadToken("not a token of this service")
    if not hmac.compare_digest(parts[2], _sign(f"{parts[0]}.{parts[1]}", secret)):
        raise BadToken("the signature is wrong")
    claims: Dict[str, Any] = json.loads(_decode(parts[1]))
    if claims.get("iss") != ISSUER:
        raise BadToken("written by another service")
    if claims["exp"] <= now:
        raise BadToken("the token has ended")
    return claims
