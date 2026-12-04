---
"@dekimuhq/crypto": minor
---

`./identity`: a signed workspace key log, and the checks around it. Opt-in; nothing existing calls it.

New exports from `@dekimuhq/crypto/identity`: `verifyWsLog`, `createWsLogEntry`, `wsLogEntryHash`, `userRef`, `wrapHash`, `bindProof`, `safetyNumber`, `verifyMemberStatement`, `WsLogError`, `WSLOG_VERSION`, `WSLOG_MAX`, and their types.

- Entries (`v: "wslog1"`: `genesis`, `migrated`, `add`, `bind`, `v2only`) are signed by a member's identity key over their RFC 8785 form and hash-linked from seq 0. Members are named by `userRef(userKey, wsId)` = HMAC-SHA-256(userKey, "uref1|" + wsId), a per-workspace pseudonym: `userKey` is a 32-byte secret the identity service keeps per user and deletes with the account, so nothing in a log (no salt, no userId) can be turned back into a person without it. Clients get each member's uref from id (`urefs`) and a wrong answer is caught through the idFp the entry binds to it. `rotate` is refused until a later release defines it.
- `verifyWsLog` throws `WsLogError` (`malformed`, `too_long`, `wrong_workspace`, `not_contiguous`, `bad_signature`, `signer_mismatch`, `signer_not_keyholder`, `superseded_signer`, `rotate_not_allowed`, `bad_genesis`, `bad_migrated`, `bad_bind`, `duplicate_add`, `epoch_changed`, `member_key_changed`, `home_unlogged`, `home_foreign_genesis`, `home_ws_second_keyholder`, `log_rollback`, `log_fork`). A signer must be a keyholder with a bound identity. Rollback and forks are judged against a device's head pin.
- A member's identity is bound by genesis/migrated/add (signed by a keyholder) or by a `bind` whose `kp` verifies under the workspace MAC key. A `bind` without a checkable proof is reported as `unproven` (first contact) and gives no signing rights, so a server that never held the workspace key cannot bind an identity to someone else's wrap. A changed identity or encryption key is `member_key_changed`; the caller accepts it per workspace through `idHist`, and `frozen` refuses entries of a superseded identity beyond a pinned seq.
- Your own workspaces (`self.homes`): entry 0 must be signed by you, the log may name only you, and a home with no log is `home_unlogged`.
- `verifyMemberStatement` checks the head statement a server returns for another member against a pin: an older `stmtSeq` is `member_stmt_rollback`, another version of the pinned statement is `identity_fork`, and a different identity is reported as `changed` or, when stmt0's `succession` is signed by the pinned key, `succeeded`.
- `safetyNumber(idFpA, idFpB)`: twelve groups of five digits, the same for both sides.
