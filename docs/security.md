# Security model

## What Epoch guarantees

- **Integrity.** Any change, deletion, insertion or reordering of a checkpointed record is detected.
- **Authenticity.** A valid bundle was signed by the holder of the agent key named in it.
- **Selective disclosure.** A bundle reveals one record. Other memories show up only as hashes.
- **Longevity (archival mode).** With `scheme="shrincs"`, signatures depend only on SHA-256, for records that must stay verifiable for decades.

## What it does not guarantee

- **Truth.** Epoch proves an agent *recorded* something, not that it is correct.
- **Completeness before a checkpoint.** Records after the last checkpoint are unsigned. `audit()` reports them as `unsigned_records`.
- **Key trust.** A bundle names its own key. Pin the agent's public key from a source you trust.
- **Confidentiality.** Ledgers are plaintext. Encrypt content before `remember()` if needed. The hash still commits to the ciphertext.

## Archival mode (SHRINCS) state: read this

SHRINCS's small signatures come from a stateful one-time-signature tree. **Signing two different messages with the same state counter lets an attacker forge signatures.**

What Epoch does:

- **Store-then-sign.** The counter is incremented and fsync'd to `state.json` *before* the signing code runs. A crash can waste a leaf but can never reuse one.
- **Exhaustion.** Once the tree is used up, Epoch records that and signs on the stateless path from then on.

What you must do:

- **Never restore `state.json` from a backup, snapshot or copy.** A plain filesystem isn't rollback-resistant. Cloning a ledger directory and signing from both copies is a key compromise.
- **For production,** back the counter with a monotonic counter in a TPM or secure element, or mirror it to several independent stores and take the maximum. See the SHRINCS working group's [state management guide](https://github.com/SHRINCS/shrincs-bip/blob/main/docs/state.md).
- **If in doubt,** rotate to a new key, or force the stateless path by marking `state.json` as `{"next": N, "exhausted": true}`.

## Key safety

`secret.key` is created with owner-only permissions (0600). Anyone holding it can sign as the agent.

## Implementation status

The default scheme, Ed25519, uses the `cryptography` library. `epoch/vendor/shrincs_ref.py` is the SHRINCS reference implementation. Its own header warns that it is for demonstration only: slow, not constant-time, and it doesn't protect key material in memory. A production SHRINCS library is future work.
