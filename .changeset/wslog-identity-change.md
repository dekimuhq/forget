---
"@dekimuhq/crypto": minor
---

`verifyWsLog` handles a member whose identity changed:

- A `frozen` bound now lifts for the entries before a later one that vouches for a successor in `idHist`: signed by the successor, or an `add` installing it, signed by another member this device already trusts. Before, a device could refuse such a log for good.
- With `self`, an `add` naming your own identity under your uref is no longer `member_key_changed`, and what your uref held before another member first installed your identity is no longer `member_key_changed` or `signer_mismatch`.
- New option `followKeyholderChanges` (off by default), for verifiers that keep no identity history and never move a key on the log's word. An identity installed by another member, and anyone it goes on to add or bind, signs only while that member stays a keyholder. Refused together with `idHist`.
