"""Command-line interface.

    epoch init ./mind --agent chronos-7 [--scheme shrincs|ed25519]
    epoch remember ./mind "text" [--kind decision] [--model llama3.1:8b]
    epoch checkpoint ./mind
    epoch prove ./mind 3 > proof.json
    epoch verify proof.json [--key <hex>]
    epoch audit ./mind
"""
from __future__ import annotations

import argparse
import json
import sys

from . import __version__
from .ledger import KINDS, Ledger, LedgerError
from .verify import verify_bundle


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="epoch", description="Tamper-evident agent memory")
    p.add_argument("--version", action="version", version=f"epoch {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("init", help="create a new ledger and agent key")
    s.add_argument("path")
    s.add_argument("--agent", required=True)
    s.add_argument("--scheme", default="shrincs", choices=["shrincs", "ed25519"])

    s = sub.add_parser("remember", help="append a memory")
    s.add_argument("path")
    s.add_argument("text")
    s.add_argument("--kind", default="memory", choices=sorted(KINDS))
    s.add_argument("--model")
    s.add_argument("--json", action="store_true", help="treat text as JSON content")

    s = sub.add_parser("checkpoint", help="sign all new memories")
    s.add_argument("path")

    s = sub.add_parser("prove", help="export a proof bundle for one memory")
    s.add_argument("path")
    s.add_argument("seq", type=int)

    s = sub.add_parser("verify", help="verify a proof bundle")
    s.add_argument("bundle")
    s.add_argument("--key", help="trusted agent public key (hex)")

    s = sub.add_parser("audit", help="re-verify an entire ledger")
    s.add_argument("path")

    a = p.parse_args(argv)
    try:
        return _run(a)
    except LedgerError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2


def _run(a) -> int:
    if a.cmd == "init":
        if a.scheme == "ed25519":
            print("warning: ed25519 is NOT quantum-resistant; use it for development only", file=sys.stderr)
        else:
            print("generating SHRINCS key (reference implementation, may take a while)...", file=sys.stderr)
        led = Ledger.create(a.path, a.agent, a.scheme)
        print(json.dumps(led.identity, indent=2))
        return 0
    if a.cmd == "remember":
        content = json.loads(a.text) if a.json else {"text": a.text}
        r = Ledger(a.path).remember(content, kind=a.kind, model=a.model)
        print(f"remembered seq={r.seq} hash={r.hash[:16]} (unsigned until checkpoint)")
        return 0
    if a.cmd == "checkpoint":
        cp = Ledger(a.path).checkpoint()
        if cp is None:
            print("nothing new to sign")
        else:
            d = cp.data
            print(f"checkpoint #{d['index']} signed: records {d['first_seq']}-{d['last_seq']}, "
                  f"root {d['root'][:16]}, signature {len(cp.signature)} bytes")
        return 0
    if a.cmd == "prove":
        print(json.dumps(Ledger(a.path).prove(a.seq), indent=2))
        return 0
    if a.cmd == "verify":
        with open(a.bundle) as f:
            res = verify_bundle(json.load(f), a.key)
        for name, ok in res.checks.items():
            print(f"  {'PASS' if ok else 'FAIL'}  {name}")
        if res.error:
            print(f"  {res.error}")
        print("VALID" if res.valid else "INVALID")
        if res.record:
            print(json.dumps(res.record, indent=2, ensure_ascii=False))
        return 0 if res.valid else 1
    if a.cmd == "audit":
        rep = Ledger(a.path).audit()
        print(f"records: {rep.records}  checkpoints: {rep.checkpoints}  unsigned: {rep.unsigned_records}")
        print(f"models seen: {', '.join(rep.models_seen) or '-'}")
        for prob in rep.problems:
            print(f"  PROBLEM  {prob}")
        print("LEDGER INTACT" if rep.valid else "LEDGER COMPROMISED")
        return 0 if rep.valid else 1
    return 1


if __name__ == "__main__":
    sys.exit(main())
