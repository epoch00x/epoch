"""Canonical encoding and hashing helpers.

Everything Epoch signs or hashes is canonical JSON: sorted keys, no whitespace,
UTF-8. The exact bytes are stored on disk and shipped inside proof bundles, so a
verifier never has to re-serialize anything (which is where most
"same data, different hash" bugs come from).
"""
from __future__ import annotations

import base64
import hashlib
import json
from typing import Any

LEAF_PREFIX = b"\x00"
NODE_PREFIX = b"\x01"


def canonical(obj: Any) -> bytes:
    """Serialize `obj` to canonical JSON bytes.

    Floats are rejected: their text form isn't stable across languages, and a
    verifier in another runtime must be able to reproduce hashes exactly.
    """
    _reject_floats(obj)
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _reject_floats(obj: Any) -> None:
    if isinstance(obj, float):
        raise TypeError("Epoch records cannot contain floats; store them as strings or scaled integers")
    if isinstance(obj, dict):
        for k, v in obj.items():
            if not isinstance(k, str):
                raise TypeError("JSON object keys must be strings")
            _reject_floats(v)
    elif isinstance(obj, (list, tuple)):
        for v in obj:
            _reject_floats(v)


def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def leaf_hash(record_bytes: bytes) -> bytes:
    """Domain-separated hash of a record (RFC 6962 style)."""
    return sha256(LEAF_PREFIX + record_bytes)


def node_hash(left: bytes, right: bytes) -> bytes:
    return sha256(NODE_PREFIX + left + right)


def b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def b64d(text: str) -> bytes:
    return base64.b64decode(text.encode("ascii"), validate=True)
