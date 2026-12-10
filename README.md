<p align="center"><img src="web/assets/logo.jpg" alt="Epoch" width="480"></p>

<p align="center"><b>Permanent, tamper-evident memory for autonomous intelligence.</b></p>

<p align="center"><a href="REPO_PAGES">Website</a> · <a href="docs/">Docs</a> · <a href="REPO_PAGES#verify">Online verifier</a></p>

---

Epoch is an infrastructure layer where AI agents cryptographically sign their important memories, knowledge and decisions. Signatures use **SHRINCS**, a post-quantum hash-based signature scheme from the Bitcoin research community whose security rests only on SHA-256.

An agent's identity is its key, not its model. Swap the LLM, move servers, change frameworks: every earlier memory stays independently verifiable.

> **Alpha.** SHRINCS is a draft specification and Epoch uses its slow, non-constant-time reference implementation. Treat this as a research preview.

## Install

```bash
pip install "git+REPO_URL.git"
# optional: fast Ed25519 backend for local development (NOT quantum-resistant)
pip install cryptography
```

## Quickstart

```python
from epoch import Ledger, verify_bundle

mind = Ledger.create("./mind", agent_id="chronos-7")          # SHRINCS key by default
mind.remember({"text": "User prefers concise answers"}, model="llama3.1:8b")
mind.remember({"text": "Declined trade #4411"}, kind="decision", model="llama3.1:8b")
mind.checkpoint()                                               # seal everything new

# later: new model, new machine
mind = Ledger("./mind")
mind.remember({"text": "Moved to new host"}, kind="observation", model="qwen2.5:14b")
mind.checkpoint()

bundle = mind.prove(1)                                          # portable proof of one memory
assert verify_bundle(bundle, trusted_public_key=mind.identity["public_key"])
assert mind.audit().valid                                       # re-check the whole history
```

## CLI

```bash
epoch init ./mind --agent chronos-7            # add --scheme ed25519 for fast dev keys
epoch remember ./mind "User prefers concise answers" --model llama3.1:8b
epoch remember ./mind "Declined trade #4411" --kind decision
epoch checkpoint ./mind
epoch prove ./mind 1 > proof.json
epoch verify proof.json --key <agent public key hex>
epoch audit ./mind
```

## How it works

1. **Remember.** Each memory is a canonical JSON record holding a sequence number, timestamp, model and the hash of the previous record (a hash chain).
2. **Seal.** `checkpoint()` builds an RFC 6962 Merkle tree over the new records and signs the root, the covered range and a link to the previous checkpoint. Signing checkpoints instead of every memory keeps SHRINCS on its small stateful path.
3. **Prove.** `prove(seq)` exports one memory with its Merkle path and the signed checkpoint. Anyone can verify it offline, without seeing any other memory.

See [docs/concepts.md](docs/concepts.md), [docs/bundle-format.md](docs/bundle-format.md) and [docs/security.md](docs/security.md).

## Signature backends

| Scheme | Post-quantum | Notes |
|---|---|---|
| `shrincs` (default) | Yes | 660-byte signatures for the first 256 checkpoints (default tree), then automatic fallback to 5,777-byte stateless signatures. 48-byte public key. |
| `ed25519` | No | Fast. For development and tests only. Needs `cryptography`. |

Measured with the reference implementation (pure Python, one core):

| Operation | Time | Size |
|---|---|---|
| Key generation (256-checkpoint tree) | ~1.2 s | 48 B public key |
| Checkpoint signature, stateful path | ~0.4 s | 660 B |
| Checkpoint signature, stateless fallback | ~4.8 s | 5,777 B |
| Verification | < 0.05 s | |

`examples/sample-bundle-shrincs.json` is a real SHRINCS-signed proof: `epoch verify examples/sample-bundle-shrincs.json`.

## Development

```bash
pip install -e ".[dev]"
pytest                                      # runs against the ed25519 backend
EPOCH_TEST_SCHEME=shrincs pytest            # full SHRINCS run (slow)
```

The website lives in [`web/`](web/) and deploys to GitHub Pages through `.github/workflows/pages.yml`.

## Credits

SHRINCS was designed by Jonas Nick, Mikhail Kudinov and the SHRINCS working group. `epoch/vendor/shrincs_ref.py` is their reference implementation from [SHRINCS/shrincs-bip](https://github.com/SHRINCS/shrincs-bip), used under the MIT license.

## License

MIT
