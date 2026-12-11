# Concepts

## Ledger

A ledger is a directory holding one agent's signed memory:

| File | Contents |
|---|---|
| `identity.json` | agent id, signature scheme, public key |
| `secret.key` | signing key, hex, mode 0600. Keep it off shared disks. |
| `state.json` | archival-mode (SHRINCS) state counter (see [security.md](security.md)) |
| `records.jsonl` | one canonical-JSON record per line |
| `checkpoints.jsonl` | one signed checkpoint per line |

## Records

```json
{"agent":"chronos-7","content":{"text":"Declined trade #4411"},"kind":"decision",
 "model":"llama3.1:8b","prev":"2327…4f56","seq":1,"ts_ms":1796888237040,"v":1}
```

- `kind` is one of `memory`, `knowledge`, `decision`, `observation`, `action`.
- `prev` is the SHA-256 of the previous record's bytes (all zeros for the first), so records form a hash chain.
- `model`, `env` and `tags` are optional. Recording the model makes "which model said this" part of the signed history.
- Canonical JSON means sorted keys, no whitespace and UTF-8. Floats are rejected because their text form differs between languages. Store decimals as strings.

## Checkpoints

A checkpoint seals every record added since the previous checkpoint:

```json
{"agent":"chronos-7","count":3,"first_seq":0,"index":0,"last_record":"b29e…5e34","last_seq":2,
 "prev":"0000…0000","public_key":"a359…300c","root":"2f86…c3d0","scheme":"ed25519","ts_ms":…,"v":1}
```

- `root` is an RFC 6962 Merkle root over the records' leaf hashes.
- `prev` is the hash of the previous checkpoint, so checkpoints chain too.
- The signature covers `"epoch/checkpoint/v1" || checkpoint bytes`. The prefix is domain separation, so a checkpoint signature can't be passed off as anything else.

### When to checkpoint

Memories are only tamper-evident once a checkpoint covers them. Good triggers:

- after every high-stakes decision
- on a timer, such as hourly
- at session end or before a model swap

In archival mode (SHRINCS), each checkpoint uses one stateful signature. The default key has 256 small stateful signatures, then falls back to the stateless path automatically.

## Proof bundles

`prove(seq)` exports one record with everything needed to verify it alone. See [bundle-format.md](bundle-format.md).

## Audits

`audit()` re-checks the full ledger: the record hash chain, contiguous checkpoint coverage, every Merkle root and every signature. It reports problems precisely, for example "checkpoint 2: Merkle root does not match records (tampering?)".

## Model swaps

The ledger doesn't care which model writes to it. Reopen the same directory from any runtime with `Ledger("./mind")` and keep going. `audit().models_seen` lists every model that has contributed to the history.
