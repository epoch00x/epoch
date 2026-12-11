"""An agent that changes models mid-life and keeps a verifiable history.

    python examples/agent_demo.py            # default (Ed25519)
    python examples/agent_demo.py shrincs    # archival mode
"""
import json
import sys
import tempfile

from epoch import Ledger, verify_bundle

scheme = sys.argv[1] if len(sys.argv) > 1 else "ed25519"
path = tempfile.mkdtemp(prefix="epoch-demo-")
mind = Ledger.create(path, agent_id="chronos-7", scheme=scheme)
key = mind.identity["public_key"]

# Era 1: running on llama
mind.remember({"text": "User prefers concise answers."}, model="llama3.1:8b")
mind.remember({"text": "Declined trade #4411: counterparty failed KYC."}, kind="decision", model="llama3.1:8b")
mind.checkpoint()
proof = mind.prove(1)

# Era 2: the agent is moved to a different model and host
mind = Ledger(path)
mind.remember({"text": "Runtime migrated."}, kind="observation", model="qwen2.5:14b", env={"host": "box-2"})
mind.checkpoint()

result = verify_bundle(proof, trusted_public_key=key)
print("decision made on llama still verifies after the swap:", result.valid)
print(json.dumps(result.record, indent=2))
report = mind.audit()
print("ledger intact:", report.valid, "| models seen:", report.models_seen)
