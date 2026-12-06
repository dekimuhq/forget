---
"@dekimuhq/crypto": minor
---

Add `enc:v2:` field encryption (`encryptFieldV2`, `decryptFieldV2`, `FieldContext`, `FieldDecryptError`). The store, record and field are authenticated, and decryption throws instead of returning `""` or passing plaintext through. `enc:v1:` is unchanged; `isEncrypted` now also recognises v2, and `decryptField` returns `""` for a v2 value.
