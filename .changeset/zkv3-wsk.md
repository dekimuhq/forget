---
"@dekimuhq/crypto": minor
---

`./vault`: `zkv3` envelope and generation-2 workspace keys. Additive; nothing existing changes behaviour.

A workspace data key derived from the RSA private exponent (`deriveWorkspaceDataKey`, `zkv2`) is only as strong as RSA, because the public key is public. Generation 2 derives from an independent random secret instead.

New: `generateWorkspaceSecret`, `deriveWorkspaceDataKeyV2` and `deriveWorkspaceMacKeyV2` (both take `{ priv, wsk }` and run the kid and private-exponent checks on `priv` first, because the wrap is RSA-OAEP to a public key the server knows and the server could otherwise mint a wrap with a `wsk` it chose), `encodeWorkspaceWrap` / `decodeWorkspaceWrap` (wrap plaintext `{ priv, wsk }`; a legacy bare PKCS8 reads as no `wsk`, and `decodeWorkspaceWrap(p, { requireWsk: true })` refuses it, which a caller must pass for any workspace already on zkv3 or the server can replay an old wrap and bring back RSA-derived keys), `VAULT_VERSION_V3`, `BLOB_ALGS`, `RESERVED_HYBRID_ALG`, `EncryptedContentV3`. A generation-2 `DataKey` makes `encryptBlob` write `zkv3` (`alg:"dk"` for member blobs, `alg:"rsa-oaep-4096"` for inbound via `{ v3: true }`); `alg` is inside the AAD. `decryptBlob` accepts zkv1, zkv2 and zkv3, keeps generation 1 and 2 keys apart, and takes `rejectV2` to refuse zkv1/zkv2 once a scope has moved. `rejectV2` is opt-in: once a workspace is migrated, drop the generation-1 key or set it on every read. Unknown `alg` values, including the reserved hybrid `x25519-mlkem768-hkdf`, fail closed. `derivePersonalDataKey` takes `{ gen: 2 }` to write zkv3 from the same key material.

The one existing test that used `"zkv3"` as its unknown-version probe now uses `"zkv9"`.
