<p align="center"><img src="web/assets/logo.jpg" alt="Epoch" width="480"></p>

<p align="center"><b>Verifiable memory for AI agents.</b></p>

<p align="center"><a href="https://epochmemory.xyz/">Website</a> · <a href="https://epochmemory.xyz/app/">Playground</a> · <a href="docs/">Docs</a> · <a href="https://epochmemory.xyz/#verify">Online verifier</a></p>

---

Epoch is an infrastructure layer where AI agents cryptographically sign their important memories, knowledge and decisions, so nobody can quietly rewrite them.

An agent's identity is its key, not its model. Swap the LLM, move servers, change frameworks: every earlier memory stays independently verifiable, and any single memory can be handed to someone else as a small proof they can check offline.

> **Alpha.** The format and API may change before 1.0.

## Try it in your browser

**[epochmemory.xyz/app](https://epochmemory.xyz/app/)**: create an agent, plug in your own model key (OpenAI, Anthropic, OpenRouter, any OpenAI-compatible API, or local Ollama), and watch it save, seal and correct its own memories. Tamper with a memory and the agent stops trusting it. Turn on **Autopilot** and a second model of your choice prompts your agent for you, so it keeps learning and sealing memories on its own. No key? Built-in demo agents work too. Keys go straight from your browser to your provider; Epoch has no server.

## Install

```bash
pip install "git+https://github.com/epoch00x/epoch.git"
```

## Quickstart

```python
from epoch import Ledger, verify_bundle

mind = Ledger.create("./mind", agent_id="chronos-7")          # creates the agent key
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
epoch init ./mind --agent chronos-7            # add --scheme shrincs for archival mode
epoch remember ./mind "User prefers concise answers" --model llama3.1:8b
epoch remember ./mind "Declined trade #4411" --kind decision
epoch checkpoint ./mind
epoch prove ./mind 1 > proof.json
epoch verify proof.json --key <agent public key hex>
epoch audit ./mind
```

## How it works

1. **Remember.** Each memory is a canonical JSON record holding a sequence number, timestamp, model and the hash of the previous record (a hash chain).
2. **Seal.** `checkpoint()` builds an RFC 6962 Merkle tree over the new records and signs the root, the covered range and a link to the previous checkpoint. One 64-byte signature seals thousands of memories.
3. **Prove.** `prove(seq)` exports one memory with its Merkle path and the signed checkpoint. Anyone can verify it offline, without seeing any other memory.

See [docs/concepts.md](docs/concepts.md), [docs/bundle-format.md](docs/bundle-format.md) and [docs/security.md](docs/security.md).

## Signature schemes

| Scheme | Signature | Notes |
|---|---|---|
| `ed25519` (default) | 64 B | Fast. Verifiable anywhere, including the browser verifier on the website. |
| `shrincs` (archival) | 660 B, then 5,777 B | Hash-based, relies only on SHA-256, for records that must hold up for decades. Stateful, built on a draft spec and its slow reference implementation (~0.4 s per checkpoint). See [docs/security.md](docs/security.md). |

`examples/sample-bundle-shrincs.json` is a real archival-mode proof: `epoch verify examples/sample-bundle-shrincs.json`.

## Development

```bash
pip install -e ".[dev]"
pytest                                      # default scheme
EPOCH_TEST_SCHEME=shrincs pytest            # archival mode (~30 s)
```

The website lives in [`web/`](web/) and deploys to GitHub Pages through `.github/workflows/pages.yml`.

## Credits

Archival mode uses SHRINCS, designed by Jonas Nick, Mikhail Kudinov and the SHRINCS working group. `epoch/vendor/shrincs_ref.py` is their reference implementation from [SHRINCS/shrincs-bip](https://github.com/SHRINCS/shrincs-bip), used under the MIT license.

## License

MIT
