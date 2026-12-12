"""Canonical JSON used for everything that is hashed or signed.

This is the subset of RFC 8785 (JCS) that crossfeed needs: object keys are sorted, there is
no insignificant whitespace, strings are UTF-8, and numbers are restricted to integers so
that no float formatting rules are involved. Floats are rejected instead of rounded.
"""

import json
from typing import Any

from crossfeed.errors import ContractError

MAX_SAFE_INT = 2**53 - 1


def canonical_json(value: Any) -> bytes:
    _check(value, "$")
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def _check(value: Any, path: str) -> None:
    if value is None or isinstance(value, (bool, str)):
        return
    if isinstance(value, int):
        if abs(value) > MAX_SAFE_INT:
            raise ContractError(f"{path}: integer outside the interoperable range")
        return
    if isinstance(value, float):
        raise ContractError(f"{path}: floats are not allowed in canonical JSON")
    if isinstance(value, (list, tuple)):
        for index, item in enumerate(value):
            _check(item, f"{path}[{index}]")
        return
    if isinstance(value, dict):
        for key, item in value.items():
            if not isinstance(key, str):
                raise ContractError(f"{path}: object keys must be strings")
            _check(item, f"{path}.{key}")
        return
    raise ContractError(f"{path}: unsupported type {type(value).__name__}")
