# @dekimuhq/crypto

## 1.17.0

### Minor Changes

- 604e4b7: `enc:v2` key rotation and a strict v1 reader. `encryptFieldV2` / `decryptFieldV2` also take a `FieldKeyring` (`loadKeyring(current, previous)`): values are written `enc:v2:<kid>:…` under the current key, with the key id (`fieldKeyId`) authenticated, and open under the key they name (`FieldDecryptError` `unknown_key` otherwise); kid-less v2 values are tried under every key. `rotateFieldV2` re-writes a value under the current key, and migrates v1 with `{ acceptV1: true, v1Key }`; `{ requireKid: true }` refuses kid-less values (`kid_required`). `decryptField` / `decryptFields` take `{ strict: true }` to throw instead of returning `""` or passing plaintext (or, in `decryptFields`, a non-string value) through. A single key keeps writing the kid-less format, and the defaults are unchanged; readers before this version cannot open keyed values, so upgrade them before the first keyring write.

## 1.16.0

### Minor Changes

- a4ba847: `openRetired` also returns each retired vault key (`vaultKey`), so a client can derive the identity that key signed with. The keyring MAC and entry checks are unchanged.

## 1.15.0

### Minor Changes

- c2eeceb: `verifyWsLog` handles a member whose identity changed:

  - A `frozen` bound now lifts for the entries before a later one that vouches for a successor in `idHist`: signed by the successor, or an `add` installing it, signed by another member this device already trusts. Before, a device could refuse such a log for good.
  - With `self`, an `add` naming your own identity under your uref is no longer `member_key_changed`, and what your uref held before another member first installed your identity is no longer `member_key_changed` or `signer_mismatch`.
  - New option `followKeyholderChanges` (off by default), for verifiers that keep no identity history and never move a key on the log's word. An identity installed by another member, and anyone it goes on to add or bind, signs only while that member stays a keyholder. Refused together with `idHist`.

## 1.14.0

### Minor Changes

- 951cfcb: `verifyWsLog`: a holder bound by a `bind` can now get a new wrap through `add`. A verifier without the workspace MAC key used to refuse that entry as `member_key_changed`; it now moves the unproven claim to the new wrap, with no signing rights. Verifiers that hold the key behave as before. Upgrade every reader before writing such an entry.

## 1.13.0

### Minor Changes

- a177f0f: vault: `deriveCommittedWorkspaceDataKey` and `deriveCommittedWorkspaceMacKey` derive the generation-2 keys of an epoch whose keyring entry has a secret but no private key. The secret must match the `wskCommit` a verified key log records for that epoch; anything else, a missing commitment included, throws `VaultKeyMismatchError`. Additive.

## 1.12.0

### Minor Changes

- 6ac4dc1: Add `enc:v2:` field encryption (`encryptFieldV2`, `decryptFieldV2`, `FieldContext`, `FieldDecryptError`). The store, record and field are authenticated, and decryption throws instead of returning `""` or passing plaintext through. `enc:v1:` is unchanged; `isEncrypted` now also recognises v2, and `decryptField` returns `""` for a v2 value.

## 1.11.0

### Minor Changes

- 771cff7: vault, identity: building blocks for rotating a workspace key. Additive; existing inputs behave as before.

  - Wrap plaintext v3 (`encodeWorkspaceWrapV3` / `decodeWorkspaceWrapV3`, async): the current epoch plus a keyring of older epochs, with legacy plaintexts read as the current epoch only. Every keyring entry that carries a private key must name that key's kid. The decoder and encoder refuse a secret reused across epochs and a private key that is not 4096-bit RSA. `rotateWorkspaceWrap` (async) builds the next epoch's wrap within size caps (8 private keys soft, 16 hard, 64 entries) and drops a private key only for epochs the caller names. `kidOfPrivatePkcs8` and `wskCommit` (a commitment to an epoch's secret) are new helpers.
  - Key log: new `remove` and `rewrap` entry types, `rotate` made usable, `wskCommit` on `genesis` and `migrated`. They are refused unless the verifier passes `allowRotate: true`. Rules checked: gapless epochs, a rotate wraps only prior keyholders and accounts for every one of them, a removed member's authority ends at its entry, held-back members may not sign, the keyring only shrinks through a `rewrap`, a recorded secret commitment never changes, one identity is never bound under two urefs. A held-back member may sign a rotate (a counter-rotation) and nothing else. The MAC key for `bind` proofs is selected by epoch: `mac` (key-derived) until a commitment is recorded, `macV2` (secret-derived) after.
  - `verifyWrapAgainstLog` checks a decoded wrap against a verified log (epoch, kids, keyring, secret commitments).
  - Identity statements may carry `leakedPredecessor` (seq 0, repeated by every later statement), and the log verifier can take a rotate signed by a keyholder's replacement identity: pending (after all other checks pass) until the caller accepts the new identity, applied at once for your own identity, whose replaced identity is frozen at a caller-given seq.
  - Pure planners `planRotation` / `planRewrap` choose who is wrapped, held back or dropped; `vouchedUrefs` and `rotationCorroboration` support the leaked-phrase and unprompted-rotation decisions.

## 1.10.0

### Minor Changes

- 0b3df3e: vault: add `wrapWithPrf` / `unwrapWithPrf` / `derivePrfKek`, a pure WebAuthn-PRF key-wrap helper (HKDF-SHA-256 to a non-extractable AES-256-GCM key, AAD bound to user, credential and vault identity). No storage, network or WebAuthn calls.
- b537b81: vault: add `rekeyVault` / `openRetired` for re-keying a vault after a leaked recovery phrase. The bundle gains optional `retired[]`, `retiredMac`, `generation` and `rekeyedAt`; retired vault keys are wrapped under an HKDF-separated key, and the keyring is authenticated with an HMAC over its RFC 8785 canonical JSON. Existing unlock and password functions are unchanged.

## 1.9.0

### Minor Changes

- e5aca7c: `./vault`: `zkv3` envelope and generation-2 workspace keys. Additive; nothing existing changes behaviour.

  A workspace data key derived from the RSA private exponent (`deriveWorkspaceDataKey`, `zkv2`) is only as strong as RSA, because the public key is public. Generation 2 derives from an independent random secret instead.

  New: `generateWorkspaceSecret`, `deriveWorkspaceDataKeyV2` and `deriveWorkspaceMacKeyV2` (both take `{ priv, wsk }` and run the kid and private-exponent checks on `priv` first, because the wrap is RSA-OAEP to a public key the server knows and the server could otherwise mint a wrap with a `wsk` it chose), `encodeWorkspaceWrap` / `decodeWorkspaceWrap` (wrap plaintext `{ priv, wsk }`; a legacy bare PKCS8 reads as no `wsk`, and `decodeWorkspaceWrap(p, { requireWsk: true })` refuses it, which a caller must pass for any workspace already on zkv3 or the server can replay an old wrap and bring back RSA-derived keys), `VAULT_VERSION_V3`, `BLOB_ALGS`, `RESERVED_HYBRID_ALG`, `EncryptedContentV3`. A generation-2 `DataKey` makes `encryptBlob` write `zkv3` (`alg:"dk"` for member blobs, `alg:"rsa-oaep-4096"` for inbound via `{ v3: true }`); `alg` is inside the AAD. `decryptBlob` accepts zkv1, zkv2 and zkv3, keeps generation 1 and 2 keys apart, and takes `rejectV2` to refuse zkv1/zkv2 once a scope has moved. `rejectV2` is opt-in: once a workspace is migrated, drop the generation-1 key or set it on every read. Unknown `alg` values, including the reserved hybrid `x25519-mlkem768-hkdf`, fail closed. `derivePersonalDataKey` takes `{ gen: 2 }` to write zkv3 from the same key material.

  The one existing test that used `"zkv3"` as its unknown-version probe now uses `"zkv9"`.

## 1.8.0

### Minor Changes

- fa67fca: Add `./identity`: Ed25519 identity keys derived from the vault key, and a signed statement chain. Opt-in: nothing existing calls it, and `unlockVault*` behave as before.

  New exports from `@dekimuhq/crypto/identity`: `deriveIdentityKey(vaultKey, userId, provider)`, `createIdStatement`, `verifyIdentity`, `signSuccession`, `identityFingerprint`, `homeCommitment`, `idStatementHash`, `IdentityKeyError`, `webCryptoEd25519`, `hasWebCryptoEd25519`, `ed25519FromNoble`, `jcs`, `ID_INFO`, `ID_STMT_VERSION`, `ID_CHAIN_MAX`, and their types.

  - `idSeed = HKDF-SHA-256(raw vault key, salt = userId, info "dekimu/id/v1")`, used as the Ed25519 seed. Never stored, so a deleted record cannot get a fresh identity minted.
  - Statements (`v: "idstmt1"`) are signed over their RFC 8785 form, hash-linked from seq 0, carry home commitments that only grow and the current encryption key id, and are capped at 16. A `succession` on statement 0, signed by the previous identity, links a re-keyed identity.
  - `verifyIdentity` throws `IdentityKeyError` (`code`: `malformed`, `too_long`, `not_contiguous`, `wrong_user`, `wrong_identity`, `bad_signature`, `bad_succession`, `homes_shrank`, `enc_kid_mismatch`, `identity_rollback`, `identity_fork`). A caller's own pin is `{idFp, stmtSeq, headHash}`: a shorter or missing chain is `identity_rollback`, another version of the pinned statement is `identity_fork`.
  - Ed25519 is injected: WebCrypto where available, or `@noble/curves` through `ed25519FromNoble` (strict RFC 8032 verification on both). The package gains no runtime dependency.

  `./vault`: new `deriveWorkspaceMacKey(privateKeyOrPkcs8, wsId, kid)` (HKDF-SHA-256, info `"dekimu/wmk/v1|" + kid`, into a non-extractable HMAC-SHA-256 key) and `WMK_INFO_PREFIX`. `deriveWorkspaceDataKey` now also checks that the private exponent `d` belongs to the public key (`p·q = n`, `d` consistent with `dp`/`dq`, which invert `e`) and throws `VaultKeyMismatchError` otherwise. Before, a key with the real public half and a chosen `d` passed the kid check, and an RSA round trip does not catch it because WebCrypto decrypts with the CRT members. Real keys are unaffected.

- 506701b: `./identity`: a signed workspace key log, and the checks around it. Opt-in; nothing existing calls it.

  New exports from `@dekimuhq/crypto/identity`: `verifyWsLog`, `createWsLogEntry`, `wsLogEntryHash`, `userRef`, `wrapHash`, `bindProof`, `safetyNumber`, `verifyMemberStatement`, `WsLogError`, `WSLOG_VERSION`, `WSLOG_MAX`, and their types.

  - Entries (`v: "wslog1"`: `genesis`, `migrated`, `add`, `bind`, `v2only`) are signed by a member's identity key over their RFC 8785 form and hash-linked from seq 0. Members are named by `userRef(userKey, wsId)` = HMAC-SHA-256(userKey, "uref1|" + wsId), a per-workspace pseudonym: `userKey` is a 32-byte secret the identity service keeps per user and deletes with the account, so nothing in a log (no salt, no userId) can be turned back into a person without it. Clients get each member's uref from id (`urefs`) and a wrong answer is caught through the idFp the entry binds to it. `rotate` is refused until a later release defines it.
  - `verifyWsLog` throws `WsLogError` (`malformed`, `too_long`, `wrong_workspace`, `not_contiguous`, `bad_signature`, `signer_mismatch`, `signer_not_keyholder`, `superseded_signer`, `rotate_not_allowed`, `bind_unverifiable`, `bad_genesis`, `bad_migrated`, `bad_bind`, `duplicate_add`, `epoch_changed`, `member_key_changed`, `home_unlogged`, `home_foreign_genesis`, `home_ws_second_keyholder`, `log_rollback`, `log_fork`). A signer must be a keyholder with a bound identity. Rollback and forks are judged against a device's head pin.
  - A member's identity is bound by genesis/migrated/add (signed by a keyholder) or by a `bind` whose `kp` verifies under the workspace MAC key. A `bind` without a checkable proof is reported as `unproven` (first contact) and gives no signing rights, so a server that never held the workspace key cannot bind an identity to someone else's wrap. A changed identity is `member_key_changed` (also through `add`, and for another identity under your own uref); a wrap replaced through `add` with the same bound identity needs no acceptance, while a `bind` naming another encryption key is always refused. A verifier without the MAC key that meets a member who signed after an unproven bind throws `bind_unverifiable`, not the hostile-log code. the caller accepts it per workspace through `idHist`, and `frozen` refuses entries of a superseded identity beyond a pinned seq.
  - Your own workspaces (`self.homes`): entry 0 must be signed by you, the log may name only you, and a home with no log is `home_unlogged`.
  - `verifyMemberStatement` checks the head statement a server returns for another member against a pin: an older `stmtSeq` is `member_stmt_rollback`, another version of the pinned statement is `identity_fork`, and a different identity is reported as `changed` or, when stmt0's `succession` is signed by the pinned key, `succeeded`; `superseded` idFps are refused (`identity_superseded`). Fixed-length base64url fields must be canonical (no spare trailing bits), so a signature cannot be re-spelled to change an entry's hash.
  - `safetyNumber(idFpA, idFpB)`: twelve groups of five digits, the same for both sides.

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
