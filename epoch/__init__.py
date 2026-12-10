"""Epoch: permanent, tamper-evident memory for autonomous agents.

    from epoch import Ledger, verify_bundle

    mind = Ledger.create("./mind", agent_id="chronos-7")
    mind.remember({"text": "user prefers concise answers"}, model="llama3.1:8b")
    mind.checkpoint()                       # signs everything new
    bundle = mind.prove(0)                  # portable proof for one memory
    assert verify_bundle(bundle, trusted_public_key=mind.identity["public_key"])
"""
from .ledger import Checkpoint, Ledger, LedgerError, Record
from .verify import AuditReport, BundleResult, verify_bundle

__version__ = "0.1.0"
__all__ = [
    "Ledger", "LedgerError", "Record", "Checkpoint",
    "verify_bundle", "BundleResult", "AuditReport", "__version__",
]
