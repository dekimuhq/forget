---
"@dekimuhq/crypto": minor
---

vault, identity: building blocks for rotating a workspace key. Additive; existing inputs behave as before.

- Wrap plaintext v3 (`encodeWorkspaceWrapV3` / `decodeWorkspaceWrapV3`, async): the current epoch plus a keyring of older epochs, with legacy plaintexts read as the current epoch only. Every keyring entry that carries a private key must name that key's kid. The decoder and encoder refuse a secret reused across epochs and a private key that is not 4096-bit RSA. `rotateWorkspaceWrap` (async) builds the next epoch's wrap within size caps (8 private keys soft, 16 hard, 64 entries) and drops a private key only for epochs the caller names. `kidOfPrivatePkcs8` and `wskCommit` (a commitment to an epoch's secret) are new helpers.
- Key log: new `remove` and `rewrap` entry types, `rotate` made usable, `wskCommit` on `genesis` and `migrated`. They are refused unless the verifier passes `allowRotate: true`. Rules checked: gapless epochs, a rotate wraps only prior keyholders and accounts for every one of them, a removed member's authority ends at its entry, held-back members may not sign, the keyring only shrinks through a `rewrap`, a recorded secret commitment never changes, one identity is never bound under two urefs. A held-back member may sign a rotate (a counter-rotation) and nothing else. The MAC key for `bind` proofs is selected by epoch: `mac` (key-derived) until a commitment is recorded, `macV2` (secret-derived) after.
- `verifyWrapAgainstLog` checks a decoded wrap against a verified log (epoch, kids, keyring, secret commitments).
- Identity statements may carry `leakedPredecessor` (seq 0, repeated by every later statement), and the log verifier can take a rotate signed by a keyholder's replacement identity: pending (after all other checks pass) until the caller accepts the new identity, applied at once for your own identity, whose replaced identity is frozen at a caller-given seq.
- Pure planners `planRotation` / `planRewrap` choose who is wrapped, held back or dropped; `vouchedUrefs` and `rotationCorroboration` support the leaked-phrase and unprompted-rotation decisions.
