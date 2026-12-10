"""The Epoch ledger: an agent's append-only, signed memory.

Layout of a ledger directory:

    identity.json     agent id, signature scheme, public key
    secret.key        signing key (hex, mode 0600) -- keep this off shared disks
    state.json        stateful-signature counter (SHRINCS only)
    records.jsonl     one canonical-JSON record per line (hash-chained)
    checkpoints.jsonl one signed checkpoint per line

Integrity model:
- Every record commits to the previous record's hash (a hash chain), so order
  and completeness are fixed.
- A checkpoint covers a contiguous range of records with a Merkle root, links
  to the previous checkpoint, and is signed by the agent key.
- Anyone holding a proof bundle can check one memory against a signed
  checkpoint without seeing any other memory.

The agent's identity is its key, not its model. Swapping the LLM, the server
or the runtime changes nothing about what already verifies.
"""
from __future__ import annotations

import json
import os
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterator, Optional

from . import merkle, signers
from .encoding import b64e, canonical, leaf_hash, sha256
from .state import StateStore

VERSION = 1
GENESIS = "0" * 64
KINDS = {"memory", "knowledge", "decision", "observation", "action"}


class LedgerError(Exception):
    pass


@dataclass(frozen=True)
class Record:
    raw: bytes  # canonical bytes, exactly as stored and hashed

    @property
    def data(self) -> dict:
        return json.loads(self.raw)

    @property
    def seq(self) -> int:
        return self.data["seq"]

    @property
    def hash(self) -> str:
        return sha256(self.raw).hex()

    @property
    def leaf(self) -> bytes:
        return leaf_hash(self.raw)


@dataclass(frozen=True)
class Checkpoint:
    raw: bytes
    signature: bytes

    @property
    def data(self) -> dict:
        return json.loads(self.raw)

    @property
    def hash(self) -> str:
        return sha256(self.raw).hex()


class Ledger:
    def __init__(self, path: str | os.PathLike):
        self.path = Path(path)
        ident = self.path / "identity.json"
        if not ident.exists():
            raise LedgerError(f"no Epoch ledger at {self.path} (run Ledger.create first)")
        self.identity = json.loads(ident.read_text())
        self._signer: Optional[signers.Signer] = None

    # ---------------------------------------------------------------- setup

    @classmethod
    def create(cls, path: str | os.PathLike, agent_id: str, scheme: str = "shrincs") -> "Ledger":
        path = Path(path)
        path.mkdir(parents=True, exist_ok=True)
        if (path / "identity.json").exists():
            raise LedgerError(f"ledger already exists at {path}")
        secret, public = signers.generate(scheme)
        key_file = path / "secret.key"
        fd = os.open(key_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write(secret.hex())
        identity = {
            "v": VERSION,
            "agent": agent_id,
            "scheme": scheme,
            "public_key": public.hex(),
            "post_quantum": scheme in signers.POST_QUANTUM,
            "created_ms": _now_ms(),
        }
        (path / "identity.json").write_text(json.dumps(identity, indent=2))
        (path / "records.jsonl").touch()
        (path / "checkpoints.jsonl").touch()
        return cls(path)

    @property
    def agent(self) -> str:
        return self.identity["agent"]

    @property
    def public_key(self) -> bytes:
        return bytes.fromhex(self.identity["public_key"])

    def _get_signer(self) -> signers.Signer:
        if self._signer is None:
            secret = bytes.fromhex((self.path / "secret.key").read_text().strip())
            self._signer = signers.load_signer(
                self.identity["scheme"], secret, StateStore(self.path / "state.json")
            )
        return self._signer

    # ---------------------------------------------------------------- read

    def records(self) -> Iterator[Record]:
        with open(self.path / "records.jsonl", "rb") as f:
            for line in f:
                line = line.rstrip(b"\n")
                if line:
                    yield Record(line)

    def checkpoints(self) -> Iterator[Checkpoint]:
        with open(self.path / "checkpoints.jsonl") as f:
            for line in f:
                if line.strip():
                    obj = json.loads(line)
                    yield Checkpoint(obj["checkpoint"].encode("utf-8"), bytes.fromhex(obj["sig"]))

    def get(self, seq: int) -> Record:
        for r in self.records():
            if r.seq == seq:
                return r
        raise LedgerError(f"no record with seq {seq}")

    def _tail(self) -> tuple[int, str]:
        last = None
        for last in self.records():
            pass
        if last is None:
            return -1, GENESIS
        return last.seq, last.hash

    def _last_checkpoint(self) -> Optional[Checkpoint]:
        last = None
        for last in self.checkpoints():
            pass
        return last

    # ---------------------------------------------------------------- write

    def remember(
        self,
        content: Any,
        kind: str = "memory",
        model: Optional[str] = None,
        env: Optional[dict] = None,
        tags: Optional[list[str]] = None,
    ) -> Record:
        """Append a memory. It becomes signed at the next checkpoint()."""
        if kind not in KINDS:
            raise LedgerError(f"kind must be one of {sorted(KINDS)}")
        seq, prev = self._tail()
        record = {
            "v": VERSION,
            "agent": self.agent,
            "seq": seq + 1,
            "prev": prev,
            "ts_ms": _now_ms(),
            "kind": kind,
            "content": content,
        }
        if model:
            record["model"] = model
        if env:
            record["env"] = env
        if tags:
            record["tags"] = list(tags)
        raw = canonical(record)
        with open(self.path / "records.jsonl", "ab") as f:
            f.write(raw + b"\n")
            f.flush()
            os.fsync(f.fileno())
        return Record(raw)

    def checkpoint(self) -> Optional[Checkpoint]:
        """Sign every record added since the last checkpoint. Returns None if nothing is new."""
        last_cp = self._last_checkpoint()
        start = last_cp.data["last_seq"] + 1 if last_cp else 0
        batch = [r for r in self.records() if r.seq >= start]
        if not batch:
            return None
        cp = {
            "v": VERSION,
            "agent": self.agent,
            "public_key": self.identity["public_key"],
            "scheme": self.identity["scheme"],
            "index": (last_cp.data["index"] + 1) if last_cp else 0,
            "prev": last_cp.hash if last_cp else GENESIS,
            "first_seq": batch[0].seq,
            "last_seq": batch[-1].seq,
            "count": len(batch),
            "last_record": batch[-1].hash,
            "root": merkle.root([r.leaf for r in batch]).hex(),
            "ts_ms": _now_ms(),
        }
        raw = canonical(cp)
        sig = self._get_signer().sign(raw)
        line = json.dumps({"checkpoint": raw.decode("utf-8"), "sig": sig.hex()}, ensure_ascii=False)
        with open(self.path / "checkpoints.jsonl", "a") as f:
            f.write(line + "\n")
            f.flush()
            os.fsync(f.fileno())
        return Checkpoint(raw, sig)

    # ---------------------------------------------------------------- proofs

    def prove(self, seq: int) -> dict:
        """Export a self-contained proof bundle for one record."""
        target_cp = None
        for cp in self.checkpoints():
            d = cp.data
            if d["first_seq"] <= seq <= d["last_seq"]:
                target_cp = cp
                break
        if target_cp is None:
            raise LedgerError(f"record {seq} is not covered by a checkpoint yet (call checkpoint())")
        d = target_cp.data
        batch = [r for r in self.records() if d["first_seq"] <= r.seq <= d["last_seq"]]
        index = seq - d["first_seq"]
        proof = merkle.inclusion_proof([r.leaf for r in batch], index)
        return {
            "epoch_bundle": VERSION,
            "record": b64e(batch[index].raw),
            "leaf_index": index,
            "tree_size": len(batch),
            "path": [p.hex() for p in proof],
            "checkpoint": b64e(target_cp.raw),
            "signature": b64e(target_cp.signature),
        }

    def audit(self):
        """Re-verify the whole ledger: hash chain, every checkpoint root, every signature."""
        from .verify import audit_ledger

        return audit_ledger(self)


def _now_ms() -> int:
    return int(time.time() * 1000)

