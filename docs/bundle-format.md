# Proof bundle format (v1)

```json
{
  "epoch_bundle": 1,
  "record": "<base64 of the record's canonical JSON bytes>",
  "leaf_index": 1,
  "tree_size": 3,
  "path": ["<hex>", "<hex>"],
  "checkpoint": "<base64 of the checkpoint's canonical JSON bytes>",
  "signature": "<base64 signature>"
}
```

Bundles carry exact bytes. Verifiers never re-serialize JSON; they hash what they were given.

## Verification steps

1. Decode `record` and `checkpoint`; parse both as JSON.
2. `record.agent == checkpoint.agent`.
3. `tree_size == checkpoint.count` and `checkpoint.first_seq + leaf_index == record.seq`.
4. Leaf `= SHA-256(0x00 || record_bytes)`. Walk `path` with the RFC 9162 §2.1.3.2 inclusion algorithm, where an interior node is `SHA-256(0x01 || left || right)`. The result must equal `checkpoint.root`.
5. Verify `signature` over `"epoch/checkpoint/v1" || checkpoint_bytes` with `checkpoint.public_key` under `checkpoint.scheme`:
   - `ed25519`: standard Ed25519.
   - `shrincs`: `shrincs_verify(message, signature, ctx=b"epoch/checkpoint/v1", pubkey)` from the SHRINCS draft. Here the context goes in SHRINCS's own `ctx` argument instead of being prepended.
6. **Pin the key.** Compare `checkpoint.public_key` with a key you obtained independently. Without this step a bundle only proves that *someone* signed it.

The reference verifiers are `epoch.verify_bundle` (Python) and the browser verifier in `web/index.html` (Merkle and Ed25519; SHRINCS in the browser is planned).
