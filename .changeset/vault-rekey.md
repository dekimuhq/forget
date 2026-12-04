---
"@dekimuhq/crypto": minor
---

vault: add `rekeyVault` / `openRetired` for re-keying a vault after a leaked recovery phrase. The bundle gains optional `retired[]`, `retiredMac`, `generation` and `rekeyedAt`; retired vault keys are wrapped under an HKDF-separated key, and the keyring is authenticated with an HMAC over its RFC 8785 canonical JSON. Existing unlock and password functions are unchanged.
