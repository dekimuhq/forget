---
"@dekimuhq/crypto": minor
---

vault: add `wrapWithPrf` / `unwrapWithPrf` / `derivePrfKek`, a pure WebAuthn-PRF key-wrap helper (HKDF-SHA-256 to a non-extractable AES-256-GCM key, AAD bound to user, credential and vault identity). No storage, network or WebAuthn calls.
