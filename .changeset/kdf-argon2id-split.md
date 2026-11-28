---
"@dekimuhq/crypto": minor
---

Add an Argon2id + HKDF password split to `./vault`, so a server that checks a login proof never receives the key that unwraps the vault. Nothing existing changes: `deriveKey` (PBKDF2) behaves as before.

New exports: `deriveKdfSplit(password, salt, params?)`, `assertKdfParams`, `kdfAuthKeyToString`, `KdfParamsError`, `KDF_VERSION_V2`, `KDF_PARAMS_V2`, `KDF_PARAM_BOUNDS`, `KDF_AUTH_INFO`, `KDF_VAULT_INFO`, and the `KdfParams` / `KdfSplit` types.

- `K = Argon2id(password, salt, m, t, p)` (default 64 MiB, 3 passes, 1 lane), then `authKey = HKDF-SHA-256(K, info "dekimu/auth/v2")` and `vaultMK = HKDF-SHA-256(K, info "dekimu/vault/v2")`. `authKey` is 32 bytes for the server. `vaultMK` is a non-extractable AES-256-GCM key that stays on the device and works with `encryptVaultKey` / `decryptVaultKey`.
- Parameters that arrive from a server are bounded (`KDF_PARAM_BOUNDS`: `m` 64 to 256 MiB, `t` 3 to 10, `p` 1 to 4, salt 16 to 64 bytes) and rejected with `KdfParamsError` otherwise, so a server cannot ask for a cheap derivation.
- Argon2id comes from `hash-wasm` (pinned exactly), loaded on first use. A page with a strict CSP needs `wasm-unsafe-eval`.
- Cross-checked against `node:crypto` Argon2id + HKDF (both outputs) in the tests on Node 24.7+, where `argon2Sync` exists; the check is skipped on Node 22.
