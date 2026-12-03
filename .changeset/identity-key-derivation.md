---
"@dekimuhq/crypto": minor
---

Add `./identity`: Ed25519 identity keys derived from the vault key, and a signed statement chain. Opt-in: nothing existing calls it, and `unlockVault*` behave as before.

New exports from `@dekimuhq/crypto/identity`: `deriveIdentityKey(vaultKey, userId, provider)`, `createIdStatement`, `verifyIdentity`, `signSuccession`, `identityFingerprint`, `homeCommitment`, `idStatementHash`, `IdentityKeyError`, `webCryptoEd25519`, `hasWebCryptoEd25519`, `ed25519FromNoble`, `jcs`, `ID_INFO`, `ID_STMT_VERSION`, `ID_CHAIN_MAX`, and their types.

- `idSeed = HKDF-SHA-256(raw vault key, salt = userId, info "dekimu/id/v1")`, used as the Ed25519 seed. Never stored, so a deleted record cannot get a fresh identity minted.
- Statements (`v: "idstmt1"`) are signed over their RFC 8785 form, hash-linked from seq 0, carry home commitments that only grow and the current encryption key id, and are capped at 16. A `succession` on statement 0, signed by the previous identity, links a re-keyed identity.
- `verifyIdentity` throws `IdentityKeyError` (`code`: `malformed`, `too_long`, `not_contiguous`, `wrong_user`, `wrong_identity`, `bad_signature`, `bad_succession`, `homes_shrank`, `enc_kid_mismatch`, `identity_rollback`, `identity_fork`). A caller's own pin is `{idFp, stmtSeq, headHash}`: a shorter or missing chain is `identity_rollback`, another version of the pinned statement is `identity_fork`.
- Ed25519 is injected: WebCrypto where available, or `@noble/curves` through `ed25519FromNoble` (strict RFC 8032 verification on both). The package gains no runtime dependency.

`./vault`: new `deriveWorkspaceMacKey(privateKeyOrPkcs8, wsId, kid)` (HKDF-SHA-256, info `"dekimu/wmk/v1|" + kid`, into a non-extractable HMAC-SHA-256 key) and `WMK_INFO_PREFIX`. `deriveWorkspaceDataKey` now also checks that the private exponent `d` belongs to the public key (`p·q = n`, `d` consistent with `dp`/`dq`, which invert `e`) and throws `VaultKeyMismatchError` otherwise. Before, a key with the real public half and a chosen `d` passed the kid check, and an RSA round trip does not catch it because WebCrypto decrypts with the CRT members. Real keys are unaffected.
