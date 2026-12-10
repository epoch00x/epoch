import json
import os

import pytest

from epoch import Ledger, LedgerError, verify_bundle
from epoch import merkle
from epoch.encoding import b64d, b64e, canonical, sha256
from epoch.state import StateStore

SCHEME = os.environ.get("EPOCH_TEST_SCHEME", "ed25519")


@pytest.fixture
def mind(tmp_path):
    return Ledger.create(tmp_path / "mind", agent_id="chronos-7", scheme=SCHEME)


def test_merkle_proofs_all_sizes():
    for n in range(1, 34):
        leaves = [sha256(bytes([i])) for i in range(n)]
        r = merkle.root(leaves)
        for i in range(n):
            proof = merkle.inclusion_proof(leaves, i)
            assert merkle.verify_inclusion(leaves[i], i, n, proof, r)
            assert not merkle.verify_inclusion(sha256(b"x"), i, n, proof, r)
            if n > 1:
                assert not merkle.verify_inclusion(leaves[i], (i + 1) % n, n, proof, r)


def test_canonical_rejects_floats():
    with pytest.raises(TypeError):
        canonical({"x": 1.5})
    assert canonical({"b": 1, "a": "é"}) == '{"a":"é","b":1}'.encode()


def test_remember_checkpoint_prove_verify(mind):
    for i in range(5):
        mind.remember({"text": f"memory {i}"}, model="llama3.1:8b")
    cp = mind.checkpoint()
    assert cp.data["count"] == 5
    assert mind.checkpoint() is None  # nothing new
    pk = mind.identity["public_key"]
    for seq in range(5):
        res = verify_bundle(mind.prove(seq), trusted_public_key=pk)
        assert res.valid, res.checks
        assert res.record["content"]["text"] == f"memory {seq}"


def test_model_swap_keeps_history_verifiable(mind):
    mind.remember({"text": "learned on llama"}, model="llama3.1:8b")
    mind.checkpoint()
    old_bundle = mind.prove(0)
    # agent moves to a new model, new server, reopened from disk
    reopened = Ledger(mind.path)
    reopened.remember({"text": "learned on qwen"}, kind="decision", model="qwen2.5:14b", env={"host": "new-box"})
    reopened.checkpoint()
    pk = mind.identity["public_key"]
    assert verify_bundle(old_bundle, pk).valid
    assert verify_bundle(reopened.prove(1), pk).valid
    rep = reopened.audit()
    assert rep.valid and rep.models_seen == ["llama3.1:8b", "qwen2.5:14b"]
    assert reopened.prove(1)["checkpoint"] != old_bundle["checkpoint"]


def test_tampered_record_in_bundle_fails(mind):
    mind.remember({"text": "transfer approved: 10 units"}, kind="decision")
    mind.checkpoint()
    bundle = mind.prove(0)
    rec = json.loads(b64d(bundle["record"]))
    rec["content"]["text"] = "transfer approved: 10000 units"
    bundle["record"] = b64e(canonical(rec))
    res = verify_bundle(bundle)
    assert not res.valid and not res.checks["merkle_inclusion"]


def test_forged_checkpoint_fails(mind):
    mind.remember({"text": "a"})
    mind.checkpoint()
    bundle = mind.prove(0)
    cp = json.loads(b64d(bundle["checkpoint"]))
    cp["ts_ms"] += 1
    bundle["checkpoint"] = b64e(canonical(cp))
    assert not verify_bundle(bundle).checks["signature"]


def test_wrong_trusted_key_fails(mind, tmp_path):
    other = Ledger.create(tmp_path / "other", "imposter", SCHEME)
    mind.remember({"text": "a"})
    mind.checkpoint()
    res = verify_bundle(mind.prove(0), trusted_public_key=other.identity["public_key"])
    assert res.checks["signature"] and not res.checks["trusted_key"] and not res.valid


def test_audit_detects_edited_ledger(mind):
    for i in range(3):
        mind.remember({"text": f"m{i}"})
    mind.checkpoint()
    assert mind.audit().valid
    p = mind.path / "records.jsonl"
    p.write_text(p.read_text().replace("m1", "mX"))
    rep = mind.audit()
    assert not rep.valid
    assert any("hash chain" in x for x in rep.problems)
    assert any("Merkle root" in x for x in rep.problems)


def test_audit_detects_deleted_record(mind):
    for i in range(3):
        mind.remember({"text": f"m{i}"})
    mind.checkpoint()
    p = mind.path / "records.jsonl"
    lines = p.read_text().splitlines()
    p.write_text("\n".join([lines[0], lines[2]]) + "\n")
    assert not mind.audit().valid


def test_unsigned_records_reported(mind):
    mind.remember({"text": "a"})
    mind.checkpoint()
    mind.remember({"text": "b"})
    rep = mind.audit()
    assert rep.valid and rep.unsigned_records == 1
    with pytest.raises(LedgerError):
        mind.prove(1)


def test_multiple_checkpoints_chain(mind):
    for batch in range(3):
        for i in range(batch + 2):
            mind.remember({"text": f"{batch}-{i}"})
        mind.checkpoint()
    cps = list(mind.checkpoints())
    assert [c.data["index"] for c in cps] == [0, 1, 2]
    assert cps[1].data["prev"] == cps[0].hash
    assert mind.audit().valid
    total = sum(c.data["count"] for c in cps)
    for seq in range(total):
        assert verify_bundle(mind.prove(seq)).valid


def test_state_store_never_reuses(tmp_path):
    st = StateStore(tmp_path / "state.json")
    got = [st.reserve(lambda c: c < 3) for _ in range(5)]
    assert got == [0, 1, 2, None, None]
    assert StateStore(tmp_path / "state.json").read()["exhausted"] is True


def test_malformed_bundle():
    res = verify_bundle({"record": "!!"})
    assert not res.valid and res.error


def test_cli_roundtrip(tmp_path, capsys):
    from epoch.cli import main

    d = str(tmp_path / "cli")
    assert main(["init", d, "--agent", "cli-agent", "--scheme", SCHEME]) == 0
    assert main(["remember", d, "hello world", "--model", "m1"]) == 0
    assert main(["checkpoint", d]) == 0
    capsys.readouterr()
    assert main(["prove", d, "0"]) == 0
    bundle = capsys.readouterr().out
    bf = tmp_path / "b.json"
    bf.write_text(bundle)
    assert main(["verify", str(bf)]) == 0
    assert main(["audit", d]) == 0


@pytest.mark.skipif(SCHEME != "shrincs", reason="set EPOCH_TEST_SCHEME=shrincs")
def test_shrincs_exhaustion_falls_back_to_stateless(tmp_path):
    from epoch.signers import ShrincsSigner, verify_shrincs

    sk, pk = ShrincsSigner.generate(bytes([1, 2]))  # balanced tree, 4 stateful leaves
    signer = ShrincsSigner(sk, StateStore(tmp_path / "state.json"))
    sigs = [signer.sign(b"checkpoint %d" % i) for i in range(6)]
    assert [len(s) < 1000 for s in sigs] == [True] * 4 + [False] * 2
    assert all(verify_shrincs(pk, b"checkpoint %d" % i, s) for i, s in enumerate(sigs))
    assert not verify_shrincs(pk, b"checkpoint 9", sigs[0])
    assert StateStore(tmp_path / "state.json").read() == {"next": 4, "exhausted": True}
