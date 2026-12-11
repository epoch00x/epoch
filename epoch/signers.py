"""Signature backends.

Epoch signs *checkpoints* (Merkle roots over batches of memories), never
individual memories. That keeps stateful hash-based keys like SHRINCS from
burning through their small-signature budget.

Backends:
- "ed25519"  : default. Fast, 64-byte signatures, verifiable in any browser.
- "shrincs"  : optional archival mode. SHRINCS (draft spec) is hash-based and
               relies only on SHA-256, for records that must hold up for
               decades. Stateful fast path + stateless fallback. EXPERIMENTAL.

Every backend signs (context, message) pairs; the context is domain separation
so a checkpoint signature can never be replayed as something else.
"""
from __future__ import annotations

import os
from typing import Protocol

from .state import StateStore

CONTEXT = b"epoch/checkpoint/v1"


class Signer(Protocol):
    scheme: str

    def public_key(self) -> bytes: ...
    def sign(self, message: bytes) -> bytes: ...


class Verifier(Protocol):
    def __call__(self, public_key: bytes, message: bytes, signature: bytes) -> bool: ...


# --------------------------------------------------------------------------
# Ed25519 (default)
# --------------------------------------------------------------------------

class Ed25519Signer:
    scheme = "ed25519"

    def __init__(self, secret: bytes):
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

        self._sk = Ed25519PrivateKey.from_private_bytes(secret)

    @staticmethod
    def generate() -> tuple[bytes, bytes]:
        secret = os.urandom(32)
        return secret, Ed25519Signer(secret).public_key()

    def public_key(self) -> bytes:
        from cryptography.hazmat.primitives import serialization

        return self._sk.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )

    def sign(self, message: bytes) -> bytes:
        return self._sk.sign(CONTEXT + message)


def verify_ed25519(public_key: bytes, message: bytes, signature: bytes) -> bool:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    try:
        Ed25519PublicKey.from_public_bytes(public_key).verify(signature, CONTEXT + message)
        return True
    except (InvalidSignature, ValueError):
        return False


# --------------------------------------------------------------------------
# SHRINCS (optional archival mode, experimental)
# --------------------------------------------------------------------------

# Balanced FXMSS tree of depth 8 = 256 small stateful signatures per key,
# i.e. 256 checkpoints before falling back to large stateless signatures.
DEFAULT_SHRINCS_STRUCTURE = bytes([1, 8])


def _shrincs():
    # Imported lazily: the reference implementation is slow pure Python and
    # only needed when the SHRINCS backend is actually used.
    from .vendor import shrincs_ref

    return shrincs_ref


class ShrincsSigner:
    """SHRINCS signer with store-then-sign state handling.

    The state counter is committed to durable storage BEFORE each signature,
    as the SHRINCS state guide requires. Reusing a counter for two different
    messages lets an attacker forge signatures.

    When the stateful budget is exhausted, signing falls back to the stateless
    path automatically (bigger signatures, same security, no state needed).
    """

    scheme = "shrincs"

    def __init__(self, secret: bytes, state: StateStore):
        if len(secret) != 82:
            raise ValueError("SHRINCS secret key must be 82 bytes")
        self._sk = secret
        self._state = state

    @staticmethod
    def generate(structure: bytes = DEFAULT_SHRINCS_STRUCTURE) -> tuple[bytes, bytes]:
        s = _shrincs()
        result = s.shrincs_keygen(os.urandom(48), structure)
        if isinstance(result, s.Err):
            raise ValueError(f"invalid SHRINCS tree structure {structure.hex()}")
        return result

    def public_key(self) -> bytes:
        return _shrincs().shrincs_pubkey_from_seckey(self._sk)

    def sign(self, message: bytes) -> bytes:
        s = _shrincs()
        structure = self._sk[64:66]
        counter = self._state.reserve(
            usable=lambda c: s.shrincs_sf_leaf_select(structure, c) is not None
        )
        # counter is None once the stateful path is exhausted -> stateless signature
        sig = s.shrincs_sign(message, CONTEXT, self._sk, counter, os.urandom(16))
        if isinstance(sig, s.Err):
            raise RuntimeError(f"SHRINCS signing failed: {type(sig).__name__}")
        return sig


def verify_shrincs(public_key: bytes, message: bytes, signature: bytes) -> bool:
    return _shrincs().shrincs_verify(message, signature, CONTEXT, public_key)


VERIFIERS: dict[str, Verifier] = {
    "ed25519": verify_ed25519,
    "shrincs": verify_shrincs,
}

HASH_BASED = {"shrincs"}


def generate(scheme: str) -> tuple[bytes, bytes]:
    if scheme == "ed25519":
        return Ed25519Signer.generate()
    if scheme == "shrincs":
        return ShrincsSigner.generate()
    raise ValueError(f"unknown scheme {scheme!r}")


def load_signer(scheme: str, secret: bytes, state: StateStore) -> Signer:
    if scheme == "ed25519":
        return Ed25519Signer(secret)
    if scheme == "shrincs":
        return ShrincsSigner(secret, state)
    raise ValueError(f"unknown scheme {scheme!r}")
