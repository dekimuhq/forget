# @dekimuhq/crypto

## 1.7.0

### Minor Changes

- 978b9ef: Add an Argon2id + HKDF password split to `./vault`, so a server that checks a login proof never receives the key that unwraps the vault. Nothing existing changes: `deriveKey` (PBKDF2) behaves as before.

  New exports: `deriveKdfSplit(password, salt, params?)`, `assertKdfParams`, `kdfAuthKeyToString`, `KdfParamsError`, `KDF_VERSION_V2`, `KDF_PARAMS_V2`, `KDF_PARAM_BOUNDS`, `KDF_AUTH_INFO`, `KDF_VAULT_INFO`, and the `KdfParams` / `KdfSplit` types.

  - `K = Argon2id(password, salt, m, t, p)` (default 64 MiB, 3 passes, 1 lane), then `authKey = HKDF-SHA-256(K, info "dekimu/auth/v2")` and `vaultMK = HKDF-SHA-256(K, info "dekimu/vault/v2")`. `authKey` is 32 bytes for the server. `vaultMK` is a non-extractable AES-256-GCM key that stays on the device and works with `encryptVaultKey` / `decryptVaultKey`.
  - Parameters that arrive from a server are bounded (`KDF_PARAM_BOUNDS`: `m` 64 to 256 MiB, `t` 3 to 10, `p` 1 to 4, salt 16 to 64 bytes) and rejected with `KdfParamsError` otherwise, so a server cannot ask for a cheap derivation.
  - Argon2id comes from `hash-wasm` (pinned exactly), loaded on first use. A page with a strict CSP needs `wasm-unsafe-eval`.
  - Cross-checked against `node:crypto` Argon2id + HKDF (both outputs) in the tests on Node 24.7+, where `argon2Sync` exists; the check is skipped on Node 22.

## 1.6.0

### Minor Changes

- 5c37440: Add an authenticated, context-bound content envelope (`zkv2`) to `./vault`. No change to `zkv1`; `encryptContent` / `decryptContent` behave as before.

  New exports: `encryptBlob(plaintext, keyMaterial, context)`, `decryptBlob(blob, { dataKey?, privateKey? }, expected)`, `deriveWorkspaceDataKey(privateKeyOrPkcs8, wsId, kid)`, `derivePersonalDataKey(vaultKey, userId)`, `blobAad`, `BlobContextError`, `VAULT_VERSION_V2`, and the `BlobContext`, `ExpectedBlobContext`, `DataKey`, `EncryptedContentV2`, `BlobKeys`, `DecryptedBlob` types.

  - The context `{scope, kid, epoch, purpose, coll, rec, field, ver}` is bound as AES-GCM AAD in RFC 8785 form. `decryptBlob` builds the AAD from the caller's `expected` context, never from the blob.
  - `cls:"member"` blobs use AES-256-GCM under a key derived with HKDF-SHA-256 (workspace: from the workspace private key, salt = workspace id, info bound to the key id; personal: from the vault key, salt = user id). A party that holds only the public key cannot produce one.
  - `cls:"inbound"` blobs keep the hybrid RSA-OAEP format with AAD and are accepted only at `ver: 0`.
  - `decryptBlob` opens `zkv1` blobs too, unless `expected.rejectV1` is set.
  - `deriveWorkspaceDataKey` accepts the PKCS8 string because `importPrivateKeyPkcs8` returns a non-extractable key by design.

## 1.5.0

### Minor Changes

- 38d48f0: `unlockVault` and `unlockVaultWithRecovery` now derive the public key from the decrypted private key and compare it with `bundle.publicKey`, throwing the new `VaultKeyMismatchError` on mismatch instead of importing the supplied value. The returned `publicKey` is always the derived key. Honest bundles behave as before; no wire-format change.

  New exports from `./vault`: `unlockVaultWithVaultKey(bundle, vaultKey)` for callers that already hold the vault key, `verifyPublicKeyBinding(privateKey, claimedPublicKey, { kid? })`, `derivePublicKeyFromPrivate(privateKey)`, and `VaultKeyMismatchError`.

## 1.4.0

### Minor Changes

- The tarball no longer includes `src/vault`. The `./vault` export has always resolved to the built `dist/vault.js`, so imports are unaffected.
- First public release, from `github.com/dekimuhq/forget`: relicensed under Apache-2.0 and published to the public npm registry. Package metadata now points at the public repository (`repository`, `homepage`, `bugs`), `engines.node` is declared as `>=22`, and every tarball ships the LICENSE, README, CHANGELOG, SECURITY and CONTRIBUTING files. No API changes.

## 1.3.0

### Minor Changes

- Add `kid` to `EncryptedContent`, `computeKid()` / `computeKidForKey()`, and
  PKCS8 private-key export/import. Enables per-workspace keypairs whose private
  key is wrapped to each member via the existing hybrid `encryptContent`.

  Additive and backward-compatible: `kid` is absent on every blob written before
  this change, and `encryptContent` omits it unless supplied. Blobs written
  without AAD still decrypt (pinned by test).

  Two properties worth knowing about if you consume this:

  - **`kid` is authenticated.** It is bound as AES-GCM additional authenticated
    data, so stripping or swapping it fails the tag check rather than silently
    changing which key a blob claims. Empty AAD is identical to omitted AAD, which
    is what keeps pre-`kid` blobs readable.
  - **A supplied `kid` is checked against the key.** `encryptContent` recomputes
    the kid of `recipientPublicKey` and throws on mismatch, instead of writing a
    blob stamped "encrypted to key K" that only some other key decrypts.

  `importPrivateKeyPkcs8` is always non-extractable — there is no `extractable`
  option, because re-wrapping a key to another member re-derives the PKCS8 from
  the caller's own wrap and never needs an exportable handle.

## 1.2.1

### Patch Changes

- Chunk `toBase64Url` (32k-element chunks) so encoding large encrypted vault payloads no longer throws `RangeError` from spreading the whole array into `String.fromCharCode`; correct the `deriveKey` doc comment (the master key is non-extractable, scoped to wrapKey/unwrapKey).
- Add a `prepack` build hook (`npm run build`) so a manual `npm publish` always rebuilds `dist` before the tarball is assembled.
- Export the receipt-signer `Signer` interface (`keyId` + `alg` + `sign(bytes)`) as the single shared declaration; `@dekimuhq/forget-receipt` and `@dekimuhq/forget-roster` re-export it, so an algorithm-agility change is one edit.

## 1.2.0

### Minor Changes

- Add `resetPasswordWithRecovery` vault flow for password recovery using a BIP39 phrase.

## 1.1.0

### Minor Changes

- Add `@dekimuhq/crypto/vault` subpath — end-to-end encryption client module (WebCrypto API, AES-256-GCM + RSA-4096, BIP39 recovery).
