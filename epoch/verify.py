"""Verification: proof bundles and full-ledger audits.

Verification needs only public data. No secret keys, no trust in the server
that produced the bundle, and no idea which LLM wrote the memory.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Optional

from . import merkle, signers
from .encoding import b64d, leaf_hash, sha256


@dataclass
class BundleResult:
    valid: bool
    checks: dict[str, bool] = field(default_factory=dict)
    record: Optional[dict] = None
    checkpoint: Optional[dict] = None
    error: Optional[str] = None

    def __bool__(self) -> bool:
        return self.valid


def verify_bundle(bundle: dict, trusted_public_key: Optional[str] = None) -> BundleResult:
    """Verify a proof bundle produced by Ledger.prove().

    If `trusted_public_key` (hex) is given, the bundle must be signed by that
    key. Without it, you learn "this memory was signed by the key inside the
    bundle", so pin the agent's key from a source you trust.
    """
    checks: dict[str, bool] = {}
    try:
        record_raw = b64d(bundle["record"])
        cp_raw = b64d(bundle["checkpoint"])
        sig = b64d(bundle["signature"])
        record = json.loads(record_raw)
        cp = json.loads(cp_raw)
        path = [bytes.fromhex(p) for p in bundle["path"]]
        index = int(bundle["leaf_index"])
        size = int(bundle["tree_size"])
    except Exception as e:  # malformed input
        return BundleResult(False, checks, error=f"malformed bundle: {e}")

    checks["same_agent"] = record.get("agent") == cp.get("agent")
    checks["in_range"] = (
        size == cp.get("count")
        and cp.get("first_seq", 0) + index == record.get("seq")
    )
    checks["merkle_inclusion"] = merkle.verify_inclusion(
        leaf_hash(record_raw), index, size, path, bytes.fromhex(cp.get("root", ""))
    )
    scheme = cp.get("scheme")
    verifier = signers.VERIFIERS.get(scheme)
    pk = bytes.fromhex(cp.get("public_key", ""))
    checks["signature"] = bool(verifier and verifier(pk, cp_raw, sig))
    if trusted_public_key is not None:
        checks["trusted_key"] = cp.get("public_key") == trusted_public_key.lower()

    valid = all(checks.values())
    return BundleResult(valid, checks, record, cp)


@dataclass
class AuditReport:
    valid: bool
    records: int
    checkpoints: int
    unsigned_records: int
    problems: list[str]
    models_seen: list[str]

    def __bool__(self) -> bool:
        return self.valid


def audit_ledger(ledger) -> AuditReport:
    problems: list[str] = []
    records = list(ledger.records())
    prev = "0" * 64
    models: list[str] = []
    for i, r in enumerate(records):
        d = r.data
        if d.get("seq") != i:
            problems.append(f"record {i}: wrong seq {d.get('seq')}")
        if d.get("prev") != prev:
            problems.append(f"record {i}: hash chain broken")
        m = d.get("model")
        if m and m not in models:
            models.append(m)
        prev = r.hash

    verify = signers.VERIFIERS[ledger.identity["scheme"]]
    pk = ledger.public_key
    cps = list(ledger.checkpoints())
    prev_cp = "0" * 64
    expected_first = 0
    for i, cp in enumerate(cps):
        d = cp.data
        if d.get("index") != i or d.get("prev") != prev_cp:
            problems.append(f"checkpoint {i}: checkpoint chain broken")
        if d.get("first_seq") != expected_first:
            problems.append(f"checkpoint {i}: gap or overlap in covered records")
        batch = records[d["first_seq"]: d["last_seq"] + 1]
        if len(batch) != d.get("count") or merkle.root([r.leaf for r in batch]).hex() != d.get("root"):
            problems.append(f"checkpoint {i}: Merkle root does not match records (tampering?)")
        if batch and batch[-1].hash != d.get("last_record"):
            problems.append(f"checkpoint {i}: last_record mismatch")
        if d.get("public_key") != ledger.identity["public_key"]:
            problems.append(f"checkpoint {i}: signed by an unexpected key")
        if not verify(pk, cp.raw, cp.signature):
            problems.append(f"checkpoint {i}: INVALID SIGNATURE")
        prev_cp = cp.hash
        expected_first = d["last_seq"] + 1

    return AuditReport(
        valid=not problems,
        records=len(records),
        checkpoints=len(cps),
        unsigned_records=len(records) - expected_first,
        problems=problems,
        models_seen=models,
    )


def bundle_digest(bundle: dict) -> str:
    """Short fingerprint of a bundle, handy for logs and UIs."""
    return sha256(b64d(bundle["record"]) + b64d(bundle["checkpoint"])).hex()[:16]
