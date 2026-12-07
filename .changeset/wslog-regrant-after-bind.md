---
"@dekimuhq/crypto": minor
---

`verifyWsLog`: a holder bound by a `bind` can now get a new wrap through `add`. A verifier without the workspace MAC key used to refuse that entry as `member_key_changed`; it now moves the unproven claim to the new wrap, with no signing rights. Verifiers that hold the key behave as before. Upgrade every reader before writing such an entry.
