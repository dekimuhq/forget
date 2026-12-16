# @dekimuhq/crypto

AES-256-GCM field encryption, the shared receipt `Signer` contract, and a WebCrypto end-to-end encryption module (`@dekimuhq/crypto/vault`). Part of [Proof of Forgetting](https://github.com/dekimuhq/forget): `@dekimuhq/forget-keystore` builds its per-subject crypto-shred on the field encryption here.

```bash
npm install @dekimuhq/crypto
```

Node ≥22.

## Field encryption

Encrypts string fields one at a time, with a versioned wire format so callers can detect encrypted-vs-plain values without a parallel schema:

```
enc:v1:<base64(iv || tag || ciphertext)>
```

- `iv` — 12 bytes, fresh random per encrypt
- `tag` — 16 bytes (GCM authentication tag — tamper detection)
- `ciphertext` — UTF-8 plaintext, AES-256-GCM encrypted

```ts
import { loadKey, encryptField, decryptField, encryptFields, decryptFields }
  from "@dekimuhq/crypto";

const key = loadKey(process.env.DATA_ENCRYPTION_KEY!); // 32 bytes, base64

// One-off encrypt
const ct = encryptField("ES-B12345678", key);
const pt = decryptField(ct, key); // → "ES-B12345678"

// Batch — encrypts only the listed string fields, leaves the rest untouched
const stored = encryptFields(profile, ["taxId", "paymentRef"], key);

// Reverse on read
const visible = decryptFields(stored, ["taxId", "paymentRef"], key);
```

### `enc:v2:` — bound to its location

`enc:v1:` authenticates the value but not where it is stored, so someone who can write to the store can copy a ciphertext from one record or field to another and it still opens. New code should use v2:

```ts
import { loadKey, encryptFieldV2, decryptFieldV2 } from "@dekimuhq/crypto";

const context = { store: "billing:profile", record: userId, field: "taxId" };
const ct = encryptFieldV2("ES-B12345678", key, context);
const pt = decryptFieldV2(ct, key, context); // throws FieldDecryptError on any failure
```

- Build the context from what you asked the store for, never from data read back with the value.
- `decryptFieldV2` never returns `""` for a failure and never passes plaintext through. Codes: `not_encrypted`, `v1_refused`, `unreadable`.
- To migrate, pass `{ acceptV1: true }`, re-write every value as v2, then remove the option. `acceptV1` accepts `enc:v1:` values only: v1 stores an empty field as `""`, and a store may still hold unencrypted values from before, so handle `""` yourself and encrypt the rest before you switch readers.
- v2 does not detect an older value of the same field being put back.
- Upgrade every reader before the first v2 write. Versions before 1.12.0 treat a v2 value as plaintext.

#### Keyrings and rotation

Pass a `FieldKeyring` instead of a single key and every value names the key it was written under:

```ts
import { loadKeyring, encryptFieldV2, decryptFieldV2, rotateFieldV2 } from "@dekimuhq/crypto";

const ring = loadKeyring(process.env.FIELD_ENCRYPTION_KEY!, process.env.FIELD_ENCRYPTION_KEYS_PREVIOUS ?? "");
const ct = encryptFieldV2("ES-B12345678", ring, context); // enc:v2:<kid>:<base64>, under ring.current
const pt = decryptFieldV2(ct, ring, context);              // the key the id names; unknown id: `unknown_key`
const next = rotateFieldV2(ct, ring, context);             // === ct when already under ring.current
```

- The key id is `fieldKeyId(key)`, 11 characters derived from the key, and it is authenticated with the value.
- A value written before key ids (`enc:v2:<base64>`) is tried under every key of the ring, current first. `rotateFieldV2` re-writes it with an id.
- `rotateFieldV2` also migrates v1: pass `{ acceptV1: true, v1Key }`, where `v1Key` is the key the `enc:v1:` values are under. A v1 value carries no location, so one that was moved to another field before the backfill is re-sealed there and the move becomes permanent. If that matters, back-fill from a trusted snapshot rather than from the live store.
- `{ requireKid: true }` refuses kid-less values (`kid_required`). Turn it on once a rotation has re-written every value, so a kid-less value put back in the store is an error.
- Every value uses a random 96-bit nonce, so keep each key under about 2^32 encryptions (the AES-GCM limit for random nonces). Rotating to a new key resets the count.
- A single `EncryptionKey` still writes the kid-less format, and reads a keyed value only when the id is its own. Readers before this version cannot open keyed values, so upgrade every reader before the first keyring write.

Rotation: generate the new key; deploy it as current with the old one in `previous`; run `rotateFieldV2` over every value and write back the ones that changed; run it again and check that nothing changes; then drop the old key.

### Key management

The package never reads environment variables. Callers pass an explicit `EncryptionKey` (via `loadKey(rawBase64)`), so test setups, key rotation, and per-tenant keys all stay in caller-side code. A typical server-side wrapper:

```ts
import { loadKey, encryptField, decryptField } from "@dekimuhq/crypto";

let cachedKey: ReturnType<typeof loadKey> | null = null;
function getKey() {
  if (cachedKey) return cachedKey;
  const raw = process.env.DATA_ENCRYPTION_KEY;
  if (!raw) throw new Error("DATA_ENCRYPTION_KEY is required");
  cachedKey = loadKey(raw);
  return cachedKey;
}

export const encrypt = (s: string) => encryptField(s, getKey());
export const decrypt = (s: string) => decryptField(s, getKey());
```

### Failure modes

- **Tampered ciphertext** — `decryptField` returns `""` rather than throwing. GCM tag mismatch is the signal; treat empty-decrypt as "the value is unrecoverable".
- **Wrong key** — same as tampered: returns `""`.
- **Missing prefix** — `decryptField` passes the input through unchanged. This makes the helpers safe to apply to mixed plain/encrypted reads during a backfill window.
- **Strict mode** (off by default; off means the fail-open behaviour above: `""` on failure, plaintext passed through) — `decryptField(value, key, { strict: true })` (and `decryptFields(..., { strict: true })`) throws `FieldDecryptError` instead: `not_encrypted` for an unprefixed value, `unreadable` for a tampered value, a wrong key or a v2 value. `decryptFields` also throws `not_encrypted` for a listed field that is present but not a string. `""` still returns `""`, the value v1 writes for a cleared field. Turn it on once the store holds no plaintext.
- **Empty string in** — `encryptField` returns `""` (no IV is consumed, no ciphertext produced). The empty case is not encrypted; treat it as a sentinel for "field cleared".

### Key rotation

1. **Generate the new key.** `openssl rand -base64 32`. Keep both old and new in your secret store.
2. **Ship a dual-read codepath.** For `enc:v2:` this is a `FieldKeyring` (above): the value names its key, and `rotateFieldV2` does steps 3-4. For `enc:v1:`, try the new key first in decrypt, fall back to the old one; always encrypt with the new key.
3. **Backfill.** Read every encrypted record, decrypt with whichever key works, re-encrypt with the new key — in a one-shot job, never inline in a request handler.
4. **Verify** that no values under the old key remain.
5. **Drop the old key** and its decrypt branch, then retire the old secret.

The wire format is intentionally versioned: adding `enc:v2:` is a non-breaking change, and `v1` keeps decrypting for as long as its prefix stays in `decryptField`.

## Receipt `Signer`

`Signer` is the detached-signature contract shared by `@dekimuhq/forget-receipt` and `@dekimuhq/forget-roster`: a key id, an algorithm (`"Ed25519"`), and `sign(bytes)`, sync or async so a KMS/HSM can back it.

```ts
import type { Signer } from "@dekimuhq/crypto";
```

## `@dekimuhq/crypto/vault`

A WebCrypto module (browser or Node ≥22, ESM only) for end-to-end encrypted content, designed so the server that stores its outputs holds ciphertext and wrapped keys only:

- `provisionVault(password)` → a vault bundle to store (password-wrapped vault key, vault-wrapped RSA-OAEP-4096 private key, public key, salt) plus a 24-word BIP39 recovery phrase to show once.
- `unlockVault(password, bundle)`, `unlockVaultWithRecovery(phrase, bundle)`, `changePassword(...)`, `resetPasswordWithRecovery(...)`.
- `encryptContent(plaintext, recipientPublicKey, kid?)` / `decryptContent(encrypted, privateKey)` — hybrid encryption: a random AES-256-GCM content key, wrapped with RSA-OAEP. An optional `kid` (truncated SHA-256 of the recipient's SPKI, see `computeKid`) is checked against the key and bound as additional authenticated data.
- `encryptBlob(plaintext, keyMaterial, context)` / `decryptBlob(blob, { dataKey?, privateKey? }, expected)` — the `zkv2` envelope. Every blob carries `{scope, kid, epoch, purpose, coll, rec, field, ver}`, bound as AAD in RFC 8785 (JCS) form. The reader passes the context it asked for; the AAD is built from that, never from the blob, so a blob moved to another record, field, purpose, scope or version fails. With a data key from `deriveWorkspaceDataKey(privateKeyOrPkcs8, wsId, kid)` or `derivePersonalDataKey(vaultKey, userId)` the blob is `cls:"member"` (AES-256-GCM under an HKDF-SHA-256 key that only holders of the underlying secret can compute). With an RSA public key it is `cls:"inbound"` (hybrid, confidential but not authenticated), accepted only at `ver: 0`. `decryptBlob` still opens `zkv1` blobs unless `expected.rejectV1` is set.

Key derivation is PBKDF2-SHA-256 with 600,000 iterations. The password-derived master key is non-extractable.

`deriveKdfSplit(password, salt, params?)` is the alternative that keeps the password-derived key off the server: Argon2id (default 64 MiB, 3 passes, 1 lane) followed by two HKDF-SHA-256 outputs. `authKey` (32 bytes) is what a server may receive as the login proof; `vaultMK` (non-extractable AES-256-GCM) wraps the vault key and never leaves the device. Parameters taken from a server must pass `assertKdfParams` (`KDF_PARAM_BOUNDS`). It needs `hash-wasm`, which loads on first use; a strict CSP needs `wasm-unsafe-eval`.

```ts
import { provisionVault, unlockVault, encryptContent, decryptContent } from "@dekimuhq/crypto/vault";
```

`deriveWorkspaceDataKey` and `deriveWorkspaceMacKey(privateKeyOrPkcs8, wsId, kid)` (an HMAC-SHA-256 key only holders of the workspace private key can compute) both check that the private exponent belongs to the public key before deriving anything, and throw `VaultKeyMismatchError` otherwise.

## `@dekimuhq/crypto/identity`

Opt-in identity keys for signing, derived from the vault key instead of stored: `deriveIdentityKey(vaultKey, userId, provider)` is HKDF-SHA-256 (salt = user id, info `dekimu/id/v1`) into an Ed25519 seed. The same vault key always gives the same identity, so deleting a stored record cannot get a new one minted.

- `createIdStatement(identity, { prev, encKid, homes, succession? })` / `verifyIdentity(chain, { identity, encKid, provider, pinned? })` — an append-only chain (at most 16) of statements signed by the identity: hash-linked, `homes` commitments (`homeCommitment(userId, wsId)`) that only grow, and the current encryption key id. Failures throw `IdentityKeyError` with a `code` (with a pin `{idFp, stmtSeq, headHash}`: `identity_rollback` when the chain is shorter, `identity_fork` when the pinned statement was replaced). They are meant to be handled softly: the vault stays unlocked.
- `signSuccession(oldIdentity, newIdPub)` links a new identity to the previous one when the vault key changes.
- `createWsLogEntry(identity, input)` / `verifyWsLog(log, { wsId, provider, users?, self?, pin?, idHist?, frozen?, mac? })` — the signed key log of a workspace (`genesis`, `migrated`, `add`, `bind`, `v2only`; `rotate`, `remove` and `rewrap` are refused unless the verifier passes `allowRotate: true`, and then checked for gapless epochs, prior-keyholder-only wraps and removed-member authority). Members are named by `userRef(userKey, wsId)`, a per-workspace pseudonym only the holder of `userKey` (the identity service; deleted with the account) can compute; clients pass id's answer as `urefs`, and a wrong one is caught through the idFp the entry binds to it. A member's identity is bound by a keyholder-signed entry or by a `bind` whose `kp` verifies under the workspace MAC key (`bindProof`); an unproven bind is first contact and gives no signing rights. A changed key throws `WsLogError` `member_key_changed`, which the caller accepts per workspace through `idHist`; a verifier that keeps no identity history, and never moves a key on the log's word, passes `followKeyholderChanges: true` instead. `verifyMemberStatement` checks another member's head statement against a pin, and `safetyNumber(idFpA, idFpB)` gives two people a number to compare.
- `verifyWrapAgainstLog(wrap, log)` checks a decoded workspace wrap (`decodeWorkspaceWrapV3` in `./vault`: current epoch plus a keyring) against a verified log's epochs and `wskCommit` commitments; `planRotation` / `planRewrap` are pure helpers that choose who a rotation wraps, holds back or drops.
- Ed25519 is injected, so this package carries no curve dependency: `webCryptoEd25519` where `hasWebCryptoEd25519()` is true, otherwise `ed25519FromNoble(ed25519)` with `@noble/curves`. The noble adapter verifies strictly (RFC 8032, `zip215: false`), like WebCrypto, and keeps the seed in JS memory while the key is held.

```ts
import { deriveIdentityKey, verifyIdentity, webCryptoEd25519 } from "@dekimuhq/crypto/identity";
```

## License

[Apache-2.0](LICENSE).
