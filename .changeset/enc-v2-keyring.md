---
"@dekimuhq/crypto": minor
---

`enc:v2` key rotation and a strict v1 reader. `encryptFieldV2` / `decryptFieldV2` also take a `FieldKeyring` (`loadKeyring(current, previous)`): values are written `enc:v2:<kid>:…` under the current key, with the key id (`fieldKeyId`) authenticated, and open under the key they name (`FieldDecryptError` `unknown_key` otherwise); kid-less v2 values are tried under every key. `rotateFieldV2` re-writes a value under the current key, and migrates v1 with `{ acceptV1: true, v1Key }`; `{ requireKid: true }` refuses kid-less values (`kid_required`). `decryptField` / `decryptFields` take `{ strict: true }` to throw instead of returning `""` or passing plaintext (or, in `decryptFields`, a non-string value) through. A single key keeps writing the kid-less format, and the defaults are unchanged; readers before this version cannot open keyed values, so upgrade them before the first keyring write.
