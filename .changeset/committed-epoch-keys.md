---
"@dekimuhq/crypto": minor
---

vault: `deriveCommittedWorkspaceDataKey` and `deriveCommittedWorkspaceMacKey` derive the generation-2 keys of an epoch whose keyring entry has a secret but no private key. The secret must match the `wskCommit` a verified key log records for that epoch; anything else, a missing commitment included, throws `VaultKeyMismatchError`. Additive.
