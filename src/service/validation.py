"""What a body may hold. A field that is not in the list is refused and not passed over, so a
request cannot slip in "role": "admin" and wait for the day somebody reads it."""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any, Dict, List, Mapping, Tuple


class BadBody(Exception):
    """A body that the service does not take. The text goes back to the caller."""


@dataclass(frozen=True)
class Text:
    shortest: int
    longest: int
    required: bool = True


def _once(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
    found: Dict[str, Any] = {}
    for key, value in pairs:
        if key in found:
            # two readers may disagree on which of the two counts
            raise BadBody("a field is there twice")
        found[key] = value
    return found


def _no_constant(name: str) -> Any:
    raise BadBody(f"{name} is not JSON")


def read(body: bytes, fields: Mapping[str, Text]) -> Dict[str, str]:
    try:
        data = json.loads(body.decode("utf-8"), object_pairs_hook=_once, parse_constant=_no_constant)
    except (ValueError, RecursionError):
        raise BadBody("the body is not JSON") from None
    if not isinstance(data, dict):
        raise BadBody("the body has to be an object")
    unknown = sorted(set(data) - set(fields))
    if unknown:
        raise BadBody(f"unknown field: {unknown[0][:40]}")

    clean: Dict[str, str] = {}
    for name, rule in fields.items():
        value = data.get(name)
        if value is None and not rule.required:
            clean[name] = ""
            continue
        if not isinstance(value, str):
            raise BadBody(f"{name} has to be text")
        if not rule.shortest <= len(value) <= rule.longest:
            raise BadBody(f"{name} has to have {rule.shortest} to {rule.longest} characters")
        if any(ord(c) < 32 and c not in "\n\t" or 0xD800 <= ord(c) <= 0xDFFF for c in value):
            raise BadBody(f"{name} holds characters that are not text")
        clean[name] = value
    return clean
