import { describe, it, expect, beforeAll } from "vitest";
import {
  generateKeypair,
  computeKidForKey,
  exportPrivateKeyPkcs8,
  deriveWorkspaceMacKey,
  deriveWorkspaceMacKeyV2,
  deriveWorkspaceDataKey,
  deriveWorkspaceDataKeyV2,
  encryptBlob,
  decryptBlob,
  decodeWorkspaceWrapV3,
  encodeWorkspaceWrapV3,
  rotateWorkspaceWrap,
  wskCommit,
} from "../src/vault/index.js";
import type { WorkspaceMacKey, BlobContext } from "../src/vault/index.js";
import {
  deriveIdentityKey,
  createIdStatement,
  idStatementHash,
  signSuccession,
  verifyIdentity,
  verifyMemberStatement,
  webCryptoEd25519,
  verifyWsLog,
  createWsLogEntry,
  wsLogEntryHash,
  userRef,
  wrapHash,
  homeCommitment,
  WsLogError,
  verifyWrapAgainstLog,
  planRotation,
  planRewrap,
  vouchedUrefs,
  rotationCorroboration,
  jcs,
} from "../src/identity/index.js";
import type {
  IdentityKey,
  WsLogEntry,
  CreateWsLogEntryInput,
  VerifyWsLogOptions,
  WsLogVerification,
  WsLogMemberRecord,
  PlanInput,
  RosterMember,
} from "../src/identity/index.js";
import { toBase64Url } from "../src/vault/encoding.js";

const provider = webCryptoEd25519;
const enc = (s: string): Uint8Array => new TextEncoder().encode(s);
const kidOf = (s: string): string => {
  const b = new Uint8Array(16);
  b.set(enc(s).slice(0, 16));
  return toBase64Url(b);
};
const WS = "ws_rot";
const userKey = (userId: string): Uint8Array =>
  new Uint8Array(32).fill(([...userId].reduce((a, c) => a + c.charCodeAt(0), 0) % 250) + 1);
const urefOf = (userId: string, ws = WS): Promise<string> => userRef(userKey(userId), ws);
const wh = (n: number): Promise<string> => wrapHash(new Uint8Array([n, 1, 2, 3]));

async function identityFor(userId: string, seedByte: number): Promise<IdentityKey> {
  const k = await crypto.subtle.importKey("raw", new Uint8Array(32).fill(seedByte), { name: "AES-GCM", length: 256 }, true, ["wrapKey", "unwrapKey"]);
  return deriveIdentityKey(k, userId, provider);
}
async function macKey(kid: string, byte: number, ws = WS): Promise<WorkspaceMacKey> {
  const key = await crypto.subtle.importKey("raw", new Uint8Array(32).fill(byte), { name: "HMAC", hash: "SHA-256" }, false, ["sign", "verify"]);
  return { wsId: ws, kid, key };
}
async function expectWsError(p: Promise<unknown>, code: string): Promise<WsLogError> {
  const err = await p.then(() => null, (e: unknown) => e);
  expect(err, `expected ${code}`).toBeInstanceOf(WsLogError);
  expect((err as WsLogError).code).toBe(code);
  return err as WsLogError;
}
function verified(v: WsLogVerification) {
  if (v.state !== "verified") throw new Error("expected a verified log");
  return v;
}

describe("workspace key rotation: key log rules", () => {
  let alice0: IdentityKey;
  let alice1: IdentityKey;
  let bob: IdentityKey;
  let carol: IdentityKey;
  let mallory: IdentityKey;
  let U: Record<string, string>;
  const K0 = kidOf("ws-key-0");
  const K1 = kidOf("ws-key-1");
  const K2 = kidOf("ws-key-2");
  const KA = kidOf("enc-alice");
  const KA2 = kidOf("enc-alice-2");
  const KB = kidOf("enc-bob");
  const KC = kidOf("enc-carol");
  const KD = kidOf("enc-dave");
  let C0: string;
  let C1: string;
  let C2: string;

  beforeAll(async () => {
    [alice0, alice1, bob, carol, mallory] = await Promise.all([
      identityFor("u_alice", 11),
      identityFor("u_alice", 12),
      identityFor("u_bob", 21),
      identityFor("u_carol", 31),
      identityFor("u_mallory", 41),
    ]);
    U = {};
    for (const u of ["u_alice", "u_bob", "u_carol", "u_dave", "u_mallory"]) U[u] = await urefOf(u);
    C0 = await wskCommit(WS, K0, new Uint8Array(32).fill(1));
    C1 = await wskCommit(WS, K1, new Uint8Array(32).fill(2));
    C2 = await wskCommit(WS, K2, new Uint8Array(32).fill(3));
  });

  const rec = async (userId: string, id: IdentityKey | null, encKid: string, n: number): Promise<WsLogMemberRecord> => ({
    uref: U[userId]!,
    idFp: id ? id.idFp : null,
    encKid,
    wrapHash: await wh(n),
  });
  type Extra = Partial<Omit<CreateWsLogEntryInput, "wsId" | "log" | "signerUref" | "type">>;
  async function push(log: WsLogEntry[], by: IdentityKey, type: CreateWsLogEntryInput["type"], extra: Extra = {}): Promise<WsLogEntry[]> {
    return [...log, await createWsLogEntry(by, { wsId: WS, log, signerUref: U[by.userId]!, type, ...extra })];
  }
  const opts = (extra: Partial<VerifyWsLogOptions> = {}): VerifyWsLogOptions => ({
    wsId: WS, provider, urefs: U, allowRotate: true, ...extra,
  });

  /** genesis(alice, epoch 0, commitment C0), add bob and carol with their identities. */
  async function team(): Promise<WsLogEntry[]> {
    let log = await push([], alice0, "genesis", {
      epoch: 0, wsPubKid: K0, wskCommit: C0, member: await rec("u_alice", alice0, KA, 1),
    });
    log = await push(log, alice0, "add", { member: await rec("u_bob", bob, KB, 2) });
    log = await push(log, alice0, "add", { member: await rec("u_carol", carol, KC, 3) });
    return log;
  }
  /** A rotate by `by` to epoch `epoch`; `wraps` are [userId, identity-as-recorded, encKid]. */
  async function rotate(
    log: WsLogEntry[],
    by: IdentityKey,
    o: {
      epoch?: number; kid?: string; commit?: string;
      wraps: Array<[string, IdentityKey | null, string]>;
      heldBack?: string[]; removed?: string[]; keyring?: number[];
    },
  ): Promise<WsLogEntry[]> {
    const epoch = o.epoch ?? 1;
    return push(log, by, "rotate", {
      epoch,
      wsPubKid: o.kid ?? K1,
      wskCommit: o.commit ?? C1,
      wraps: await Promise.all(o.wraps.map(([u, id, k], n) => rec(u, id, k, 50 + n))),
      heldBack: (o.heldBack ?? []).map((u) => U[u]!),
      removed: (o.removed ?? []).map((u) => U[u]!),
      keyringEpochs: o.keyring ?? [epoch - 1],
    });
  }
  const fullRotate = (log: WsLogEntry[], by: IdentityKey = alice0) =>
    rotate(log, by, { wraps: [["u_alice", alice0, KA], ["u_bob", bob, KB], ["u_carol", carol, KC]] });

  // ── Admission ──────────────────────────────────────────────────

  it("rotate, remove and rewrap are refused unless the verifier opts in (rotate_not_allowed)", async () => {
    const log = await fullRotate(await team());
    await expectWsError(verifyWsLog(log, opts({ allowRotate: false })), "rotate_not_allowed");
    await expectWsError(verifyWsLog(log, { wsId: WS, provider, urefs: U }), "rotate_not_allowed");
    const removed = await push(await team(), alice0, "remove", { uref: U["u_bob"]! });
    await expectWsError(verifyWsLog(removed, { wsId: WS, provider, urefs: U }), "rotate_not_allowed");
    const rewrapped = await push(await team(), alice0, "rewrap", {
      wskCommit: C0, keyringEpochs: [], heldBack: [],
      wraps: [await rec("u_alice", alice0, KA, 1), await rec("u_bob", bob, KB, 2), await rec("u_carol", carol, KC, 3)],
    });
    await expectWsError(verifyWsLog(rewrapped, { wsId: WS, provider, urefs: U }), "rotate_not_allowed");
    verified(await verifyWsLog(rewrapped, opts()));
  });

  it("a rotate advances the epoch, records the commitment and the keyring, and lists the wrapped members", async () => {
    const log = await fullRotate(await team());
    const v = verified(await verifyWsLog(log, opts()));
    expect(v.epoch).toBe(1);
    expect(v.wsPubKid).toBe(K1);
    expect(v.keyringEpochs).toEqual([0]);
    expect(v.epochs.map((e) => [e.epoch, e.wsPubKid, e.wskCommit, e.seq])).toEqual([[0, K0, C0, 0], [1, K1, C1, 3]]);
    expect(v.members.map((m) => m.userId).sort()).toEqual(["u_alice", "u_bob", "u_carol"]);
    expect(v.members.every((m) => !m.held && !m.removed)).toBe(true);
    expect(v.pending).toBeNull();
    // Later entries continue the new epoch.
    const more = await push(log, alice0, "add", { member: await rec("u_mallory", null, KD, 9) });
    expect(more[4]!.epoch).toBe(1);
    expect(more[4]!.wsPubKid).toBe(K1);
    verified(await verifyWsLog(more, opts()));
  });

  it("wskCommit is accepted on genesis and migrated and refused on entries that cannot carry one", async () => {
    const log = await team();
    expect(log[0]!.wskCommit).toBe(C0);
    const migrated = await push([], alice0, "migrated", {
      epoch: 0, wsPubKid: K0, wskCommit: C0, wrapIndexDigest: C0, basis: "pinned",
      wraps: [await rec("u_alice", alice0, KA, 1)],
    });
    expect(verified(await verifyWsLog(migrated, opts())).epochs[0]!.wskCommit).toBe(C0);
    // add and bind have no such field.
    const base = { ...log[1]!, wskCommit: C0 } as WsLogEntry;
    const sig = toBase64Url(await alice0.sign(enc(jcs({ ...base, sig: null }))));
    await expectWsError(verifyWsLog([log[0]!, { ...base, sig }], opts()), "malformed");
  });

  // ── Verifier rules ────────────────────────────────────────────

  it("rotate_wraps_only_prior_keyholders: a stranger, a held-back member and a removed member cannot be wrapped", async () => {
    const t = await team();
    // Control: wrapping exactly the prior keyholders verifies.
    verified(await verifyWsLog(await fullRotate(t), opts()));
    // A uref nobody logged rides in through `wraps`.
    const stranger = await rotate(t, alice0, {
      wraps: [["u_alice", alice0, KA], ["u_bob", bob, KB], ["u_carol", carol, KC], ["u_mallory", null, KD]],
    });
    await expectWsError(verifyWsLog(stranger, opts()), "wraps_non_keyholder");
    // A member held back by the previous rotation holds no wrap of that epoch.
    const held = await rotate(t, alice0, { wraps: [["u_alice", alice0, KA], ["u_bob", bob, KB]], heldBack: ["u_carol"] });
    verified(await verifyWsLog(held, opts()));
    const again = await rotate(held, alice0, {
      epoch: 2, kid: K2, commit: C2, keyring: [1, 0],
      wraps: [["u_alice", alice0, KA], ["u_bob", bob, KB], ["u_carol", carol, KC]],
    });
    await expectWsError(verifyWsLog(again, opts()), "wraps_non_keyholder");
    // A member an admin removed cannot be wrapped either.
    const gone = await push(t, alice0, "remove", { uref: U["u_carol"]! });
    const wrapGone = await fullRotate(gone);
    await expectWsError(verifyWsLog(wrapGone, opts()), "wraps_non_keyholder");
  });

  it("a rotate wrapping an identity other than the one the log binds is refused", async () => {
    const swapped = await rotate(await team(), alice0, {
      wraps: [["u_alice", alice0, KA], ["u_bob", mallory, KB], ["u_carol", carol, KC]],
    });
    await expectWsError(verifyWsLog(swapped, opts()), "bad_rotate");
  });

  it("rotate_signed_by_removed_member_after_remove_refused", async () => {
    const t = await team();
    // Before the remove entry bob's rotate is fine (control).
    verified(await verifyWsLog(await fullRotate(t, bob), opts()));
    const removed = await push(t, alice0, "remove", { uref: U["u_bob"]! });
    const v = verified(await verifyWsLog(removed, opts()));
    expect(v.members.find((m) => m.userId === "u_bob")!.removed).toBe(true);
    const bobRotates = await rotate(removed, bob, { wraps: [["u_alice", alice0, KA], ["u_carol", carol, KC]], removed: ["u_bob"] });
    await expectWsError(verifyWsLog(bobRotates, opts()), "superseded_signer");
    // Any entry bob signs after the remove is refused, not only a rotate.
    const bobAdds = await push(removed, bob, "add", { member: await rec("u_mallory", null, KD, 9) });
    await expectWsError(verifyWsLog(bobAdds, opts()), "superseded_signer");
    // The same rotate by alice drops him.
    const ok = await rotate(removed, alice0, { wraps: [["u_alice", alice0, KA], ["u_carol", carol, KC]], removed: ["u_bob"] });
    expect(verified(await verifyWsLog(ok, opts())).members.map((m) => m.userId).sort()).toEqual(["u_alice", "u_carol"]);
  });

  it("remove: only a current keyholder, never the signer, and a removed member is not re-added before a rotate", async () => {
    const t = await team();
    await expectWsError(verifyWsLog(await push(t, alice0, "remove", { uref: U["u_mallory"]! }), opts()), "bad_remove");
    await expectWsError(verifyWsLog(await push(t, alice0, "remove", { uref: U["u_alice"]! }), opts()), "bad_remove");
    const once = await push(t, alice0, "remove", { uref: U["u_bob"]! });
    await expectWsError(verifyWsLog(await push(once, alice0, "remove", { uref: U["u_bob"]! }), opts()), "bad_remove");
    await expectWsError(
      verifyWsLog(await push(once, alice0, "add", { member: await rec("u_bob", bob, KB, 7) }), opts()),
      "member_removed",
    );
  });

  it("rotate_signer_not_keyholder_at_previous_seq: a stranger, an unbound holder or a held-back member cannot rotate", async () => {
    const t = await team();
    const byStranger = await rotate(t, mallory, { wraps: [["u_alice", alice0, KA], ["u_bob", bob, KB], ["u_carol", carol, KC]] });
    await expectWsError(verifyWsLog(byStranger, opts()), "signer_not_keyholder");
    // A held-back member may sign nothing but a rotate (a counter-rotation); see the recovery test.
    const held = await rotate(t, alice0, { wraps: [["u_alice", alice0, KA], ["u_bob", bob, KB]], heldBack: ["u_carol"] });
    await expectWsError(
      verifyWsLog(await push(held, carol, "add", { member: await rec("u_mallory", null, KD, 9) }), opts()),
      "signer_not_keyholder",
    );
    // Re-granted through an add, the same member may sign again.
    const regrant = await push(held, alice0, "add", { member: await rec("u_carol", carol, KC, 33) });
    const back = await rotate(regrant, carol, {
      epoch: 2, kid: K2, commit: C2, keyring: [1, 0],
      wraps: [["u_alice", alice0, KA], ["u_bob", bob, KB], ["u_carol", carol, KC]],
    });
    expect(verified(await verifyWsLog(back, opts())).epoch).toBe(2);
  });

  it("the signer must hold a new wrap, and every keyholder is accounted for exactly once", async () => {
    const t = await team();
    await expectWsError(
      verifyWsLog(await rotate(t, alice0, { wraps: [["u_bob", bob, KB], ["u_carol", carol, KC]], removed: ["u_alice"] }), opts()),
      "bad_rotate",
    );
    // Carol silently dropped: in no list at all.
    await expectWsError(
      verifyWsLog(await rotate(t, alice0, { wraps: [["u_alice", alice0, KA], ["u_bob", bob, KB]] }), opts()),
      "bad_rotate",
    );
    // Carol both wrapped and held back.
    await expectWsError(
      verifyWsLog(await rotate(t, alice0, { wraps: [["u_alice", alice0, KA], ["u_bob", bob, KB], ["u_carol", carol, KC]], heldBack: ["u_carol"] }), opts()),
      "bad_rotate",
    );
    // heldBack naming someone never logged.
    await expectWsError(
      verifyWsLog(await rotate(t, alice0, { wraps: [["u_alice", alice0, KA], ["u_bob", bob, KB], ["u_carol", carol, KC]], heldBack: ["u_mallory"] }), opts()),
      "bad_rotate",
    );
    // `removed` may name a uref the log never listed (an erased account).
    verified(await verifyWsLog(
      await rotate(t, alice0, { wraps: [["u_alice", alice0, KA], ["u_bob", bob, KB], ["u_carol", carol, KC]], removed: ["u_mallory"] }),
      opts(),
    ));
  });

  it("epochs_gapless_from_zero: a skipped epoch, a repeat, a reused key and a log that does not start at 0 are refused", async () => {
    const t = await team();
    const wraps: Array<[string, IdentityKey | null, string]> = [["u_alice", alice0, KA], ["u_bob", bob, KB], ["u_carol", carol, KC]];
    await expectWsError(verifyWsLog(await rotate(t, alice0, { epoch: 2, kid: K1, commit: C1, wraps, keyring: [1, 0] }), opts()), "epoch_gap");
    await expectWsError(verifyWsLog(await rotate(t, alice0, { epoch: 0, kid: K1, wraps, keyring: [0] }), opts()), "epoch_gap");
    await expectWsError(verifyWsLog(await rotate(t, alice0, { kid: K0, wraps }), opts()), "bad_rotate");
    // Entry 0 at epoch 1: fine for a log that never rotates (unchanged), refused once it does.
    let late = await push([], alice0, "genesis", { epoch: 1, wsPubKid: K0, wskCommit: C0, member: await rec("u_alice", alice0, KA, 1) });
    verified(await verifyWsLog(late, opts()));
    late = await push(late, alice0, "rotate", {
      epoch: 2, wsPubKid: K1, wskCommit: C1, wraps: [await rec("u_alice", alice0, KA, 1)], heldBack: [], removed: [], keyringEpochs: [1],
    });
    await expectWsError(verifyWsLog(late, opts()), "epoch_gap");
  });

  it("keyringEpochs is a strictly descending subset of the older epochs; a rewrap may shrink it but never regrow it", async () => {
    const t = await team();
    const wraps: Array<[string, IdentityKey | null, string]> = [["u_alice", alice0, KA], ["u_bob", bob, KB], ["u_carol", carol, KC]];
    // Any strictly descending subset of the older epochs, empty included (a counter-rotation need not carry the epoch it replaces).
    expect(verified(await verifyWsLog(await rotate(t, alice0, { wraps, keyring: [] }), opts())).keyringEpochs).toEqual([]);
    // An epoch the log does not have, or not older than the new one.
    await expectWsError(verifyWsLog(await rotate(t, alice0, { wraps, keyring: [3] }), opts()), "bad_rotate");
    await expectWsError(verifyWsLog(await rotate(t, alice0, { wraps, keyring: [1] }), opts()), "bad_rotate");
    // Not strictly descending: not even a well-formed entry.
    await expectWsError(rotate(t, alice0, { wraps, keyring: [0, 5] }), "malformed");
    const r1 = await rotate(t, alice0, { wraps });
    expect(
      verified(await verifyWsLog(await rotate(r1, alice0, { epoch: 2, kid: K2, commit: C2, wraps, keyring: [1] }), opts())).keyringEpochs,
    ).toEqual([1]);
    const r2 = await rotate(r1, alice0, { epoch: 2, kid: K2, commit: C2, wraps, keyring: [1, 0] });
    expect(verified(await verifyWsLog(r2, opts())).keyringEpochs).toEqual([1, 0]);
    // Retire epoch 0 through a rewrap: a recorded decision. The epoch stays in `epochs`.
    const r3 = await push(r2, alice0, "rewrap", {
      wskCommit: C2, keyringEpochs: [1], heldBack: [],
      wraps: [await rec("u_alice", alice0, KA, 60), await rec("u_bob", bob, KB, 61), await rec("u_carol", carol, KC, 62)],
    });
    const v = verified(await verifyWsLog(r3, opts()));
    expect(v.keyringEpochs).toEqual([1]);
    expect(v.epochs.map((e) => e.epoch)).toEqual([0, 1, 2]);
    // A rewrap cannot bring an epoch back.
    const r4 = await push(r3, alice0, "rewrap", {
      wskCommit: C2, keyringEpochs: [1, 0], heldBack: [],
      wraps: [await rec("u_alice", alice0, KA, 63), await rec("u_bob", bob, KB, 64), await rec("u_carol", carol, KC, 65)],
    });
    await expectWsError(verifyWsLog(r4, opts()), "bad_rewrap");
  });

  it("rewrap: never entry 0, never changes a recorded commitment, wraps prior keyholders only", async () => {
    const t = await team();
    const wraps = async () => [await rec("u_alice", alice0, KA, 60), await rec("u_bob", bob, KB, 61), await rec("u_carol", carol, KC, 62)];
    // The builder refuses it, so sign the body by hand.
    const body = {
      v: "wslog1" as const, wsId: WS, seq: 0, prev: null, type: "rewrap" as const, epoch: 0, wsPubKid: K0,
      signer: { uref: U["u_alice"]!, idPub: alice0.idPub }, wskCommit: C0, keyringEpochs: [], heldBack: [],
      wraps: [await rec("u_alice", alice0, KA, 1)], at: "2026-12-06T00:00:00Z",
    };
    const entry0 = { ...body, sig: toBase64Url(await alice0.sign(enc(jcs({ ...body, sig: null })))) } as WsLogEntry;
    await expectWsError(verifyWsLog([entry0], opts()), "bad_genesis");
    verified(await verifyWsLog(await push(t, alice0, "rewrap", { wskCommit: C0, keyringEpochs: [], heldBack: [], wraps: await wraps() }), opts()));
    await expectWsError(
      verifyWsLog(await push(t, alice0, "rewrap", { wskCommit: C1, keyringEpochs: [], heldBack: [], wraps: await wraps() }), opts()),
      "bad_rewrap",
    );
    await expectWsError(
      verifyWsLog(await push(t, alice0, "rewrap", {
        wskCommit: C0, keyringEpochs: [], heldBack: [],
        wraps: [...(await wraps()), await rec("u_mallory", null, KD, 9)],
      }), opts()),
      "wraps_non_keyholder",
    );
    // A rewrap keeps the epoch and key: it cannot carry another epoch.
    const odd = await createWsLogEntry(alice0, {
      wsId: WS, log: t, type: "rewrap", signerUref: U["u_alice"]!,
      wskCommit: C0, keyringEpochs: [], heldBack: [], wraps: await wraps(),
    });
    const forged = { ...odd, epoch: 1 };
    const sig = toBase64Url(await alice0.sign(enc(jcs({ ...forged, sig: null }))));
    await expectWsError(verifyWsLog([...t, { ...forged, sig }], opts()), "epoch_changed");
  });

  it("a held-back member keeps the old wrap, may not sign, and is re-granted through an add", async () => {
    const t = await team();
    const held = await rotate(t, alice0, { wraps: [["u_alice", alice0, KA], ["u_bob", bob, KB]], heldBack: ["u_carol"] });
    const v = verified(await verifyWsLog(held, opts()));
    const c = v.members.find((m) => m.userId === "u_carol")!;
    expect([c.held, c.wrapHash]).toEqual([true, await wh(3)]);
    await expectWsError(
      verifyWsLog(await push(held, carol, "add", { member: await rec("u_mallory", null, KD, 9) }), opts()),
      "signer_not_keyholder",
    );
    const back = await push(held, alice0, "add", { member: await rec("u_carol", carol, KC, 77) });
    expect(verified(await verifyWsLog(back, opts())).members.find((m) => m.userId === "u_carol")!.held).toBe(false);
  });

  // ── wmk selector ──────────────────────────────────────────────

  it("gen1_epoch0_kp_v1_accepted_then_refused_after_wsk_rewrap", async () => {
    const mac1 = await macKey(K0, 7);
    const mac2 = await macKey(K0, 8);
    // A generation-1 workspace: epoch 0 with no commitment.
    let log = await push([], alice0, "genesis", { epoch: 0, wsPubKid: K0, member: await rec("u_alice", alice0, KA, 1) });
    log = await push(log, alice0, "add", { member: await rec("u_bob", null, KB, 2) });
    log = await push(log, alice0, "bind", { member: await rec("u_bob", bob, KB, 2), mac: mac1 });
    const pre = verified(await verifyWsLog(log, opts({ mac: mac1, macV2: mac2 })));
    expect(pre.members.find((m) => m.userId === "u_bob")!.idFp).toBe(bob.idFp);

    // The wsk upgrade: a rewrap records the epoch's first commitment.
    log = await push(log, alice0, "rewrap", {
      wskCommit: C0, keyringEpochs: [], heldBack: [],
      wraps: [await rec("u_alice", alice0, KA, 5), await rec("u_bob", bob, KB, 6)],
    });
    log = await push(log, alice0, "add", { member: await rec("u_carol", null, KC, 3) });
    const v1Bind = await push(log, alice0, "bind", { member: await rec("u_carol", carol, KC, 3), mac: mac1 });
    const v2Bind = await push(log, alice0, "bind", { member: await rec("u_carol", carol, KC, 3), mac: mac2 });

    // Still accepted: bob's v1 proof sits before the rewrap.
    const refused = verified(await verifyWsLog(v1Bind, opts({ mac: mac1, macV2: mac2 })));
    expect(refused.members.find((m) => m.userId === "u_bob")!.idFp).toBe(bob.idFp);
    // Refused: a v1 proof after the rewrap proves nothing (first contact, no keyholder rights).
    const carolV1 = refused.members.find((m) => m.userId === "u_carol")!;
    expect([carolV1.idFp, carolV1.status]).toEqual([null, "unproven"]);
    // Control: the v2 proof of the same bind is accepted.
    const accepted = verified(await verifyWsLog(v2Bind, opts({ mac: mac1, macV2: mac2 })));
    expect(accepted.members.find((m) => m.userId === "u_carol")!.idFp).toBe(carol.idFp);
    // The selector is per entry: with only the v2 key, the pre-rewrap v1 bind cannot be
    // checked, so the rewrap that restates bob's identity is not judged hostile either.
    await expectWsError(verifyWsLog(v2Bind, opts({ macV2: mac2 })), "bind_unverifiable");
    // A holder bound by a v1 proof after the rewrap cannot sign.
    const signs = await push(v1Bind, carol, "add", { member: await rec("u_mallory", null, KD, 9) });
    await expectWsError(verifyWsLog(signs, opts({ mac: mac1, macV2: mac2 })), "signer_not_keyholder");
    // And a verifier without the v2 key cannot tell: bind_unverifiable, not a hostile-log code.
    await expectWsError(verifyWsLog(signs, opts({ mac: mac1 })), "bind_unverifiable");
  });

  it("a generation-2 log never accepts a bind proved under the generation-1 key", async () => {
    const mac1 = await macKey(K0, 7);
    const mac2 = await macKey(K0, 8);
    let log = await team();
    log = await push(log, alice0, "add", { member: await rec("u_mallory", null, KD, 9) });
    const v1 = await push(log, alice0, "bind", { member: await rec("u_mallory", mallory, KD, 9), mac: mac1 });
    const v2 = await push(log, alice0, "bind", { member: await rec("u_mallory", mallory, KD, 9), mac: mac2 });
    const idOf = (v: WsLogVerification) => verified(v).members.find((m) => m.userId === "u_mallory")!.idFp;
    expect(idOf(await verifyWsLog(v1, opts({ mac: mac1, macV2: mac2 })))).toBeNull();
    expect(idOf(await verifyWsLog(v2, opts({ mac: mac1, macV2: mac2 })))).toBe(mallory.idFp);
  });

  // ── Leaked-phrase identity continuity ─────────────────────────

  describe("leaked-phrase identity continuity", () => {
    /** team + a rotate signed by alice's NEW identity (same uref), naming itself with the new idFp. */
    async function leakedRotate(): Promise<WsLogEntry[]> {
      let log = await push([], alice0, "genesis", { epoch: 0, wsPubKid: K0, wskCommit: C0, member: await rec("u_alice", alice0, KA, 1) });
      log = await push(log, alice0, "add", { member: await rec("u_bob", bob, KB, 2) });
      return rotate(log, alice1, { wraps: [["u_alice", alice1, KA2], ["u_bob", bob, KB]] });
    }
    const hist = (accept: boolean) => ({
      u_alice: accept
        ? [{ idFp: alice0.idFp, fromSeq: 0 }, { idFp: alice1.idFp, fromSeq: 2 }]
        : [{ idFp: alice0.idFp, fromSeq: 0 }],
    });
    const leakedFrom = () => ({ [alice1.idFp]: alice0.idFp });
    const ownSelf = (freezeSeq: number) => ({
      identity: alice1, homes: [] as string[], leakedPredecessors: [{ idFp: alice0.idFp, freezeSeq }],
    });

    it("a rotate by a new identity of an existing keyholder is refused unless a statement names the predecessor", async () => {
      const log = await leakedRotate();
      await expectWsError(verifyWsLog(log, opts({ idHist: hist(true) })), "signer_not_keyholder");
      // A claim naming someone else's identity does not help.
      await expectWsError(
        verifyWsLog(log, opts({ idHist: hist(true), leakedFrom: { [alice1.idFp]: bob.idFp } })),
        "signer_not_keyholder",
      );
      // Only a rotate can take over a record: an add by the new identity is refused.
      let t = await push([], alice0, "genesis", { epoch: 0, wsPubKid: K0, wskCommit: C0, member: await rec("u_alice", alice0, KA, 1) });
      t = await push(t, alice1, "add", { member: await rec("u_bob", bob, KB, 2) });
      await expectWsError(
        verifyWsLog(t, opts({ leakedFrom: { [alice1.idFp]: alice0.idFp } })),
        "signer_not_keyholder",
      );
    });

    it("leaked_rotate_is_d8_pending_until_the_new_identity_is_accepted", async () => {
      const log = await leakedRotate();
      const pending = verified(await verifyWsLog(log, opts({ idHist: hist(false), leakedFrom: leakedFrom() })));
      expect(pending.pending).toMatchObject({
        seq: 2, type: "rotate", uref: U["u_alice"], userId: "u_alice", idFp: alice1.idFp, predecessorIdFp: alice0.idFp,
      });
      // Nothing from the rotate is applied: still epoch 0, the old identity, the old wrap.
      expect(pending.epoch).toBe(0);
      expect(pending.wsPubKid).toBe(K0);
      expect(pending.members.find((m) => m.userId === "u_alice")!.idFp).toBe(alice0.idFp);
      expect(pending.members.find((m) => m.userId === "u_alice")!.encKid).toBe(KA);
      // The pinnable head is the last applied entry; the served head is the whole chain.
      expect(pending.head).toEqual({ seq: 1, headHash: await wsLogEntryHash(log[1]!) });
      expect(pending.servedHead).toEqual({ seq: 2, headHash: await wsLogEntryHash(log[2]!) });
      // A device that does not resolve the uref to a person cannot accept it either.
      const noUser = verified(await verifyWsLog(log, opts({ urefs: null, leakedFrom: leakedFrom() })));
      expect(noUser.pending).not.toBeNull();
      // Accepted through the usual per-workspace history: applied, head and servedHead agree.
      const applied = verified(await verifyWsLog(log, opts({ idHist: hist(true), leakedFrom: leakedFrom() })));
      expect(applied.pending).toBeNull();
      expect(applied.epoch).toBe(1);
      expect(applied.head).toEqual(applied.servedHead);
      const a = applied.members.find((m) => m.userId === "u_alice")!;
      expect([a.idFp, a.encKid]).toEqual([alice1.idFp, KA2]);
    });

    it("leaked_idfp0_entry_after_the_first_idfp1_entry_is_refused, also while the rotate is pending", async () => {
      const log = await leakedRotate();
      const late = await push(log, alice0, "v2only");
      await expectWsError(verifyWsLog(late, opts({ idHist: hist(true), leakedFrom: leakedFrom() })), "superseded_signer");
      // Pending view: the replaced identity is refused too, not merely passed along.
      await expectWsError(verifyWsLog(late, opts({ idHist: hist(false), leakedFrom: leakedFrom() })), "superseded_signer");
      // Control: the new identity keeps signing after the accept.
      const ok = await push(log, alice1, "v2only");
      expect(verified(await verifyWsLog(ok, opts({ idHist: hist(true), leakedFrom: leakedFrom() }))).v2only).toBe(true);
    });

    it("pending_later_entries_need_a_keyholder_or_the_pending_identity", async () => {
      const log = await leakedRotate();
      const o = opts({ idHist: hist(false), leakedFrom: leakedFrom() });
      // A stranger's entry after a pending rotate is refused (it used to be passed along and covered by `head`).
      const stranger = await createWsLogEntry(mallory, {
        wsId: WS, log, signerUref: U["u_mallory"]!, type: "rotate", epoch: 2, wsPubKid: K2, wskCommit: C2,
        wraps: [await rec("u_mallory", mallory, KD, 77)], heldBack: [], removed: [], keyringEpochs: [1, 0],
      });
      await expectWsError(verifyWsLog([...log, stranger], o), "signer_not_keyholder");
      // A keyholder of the applied state and the pending identity itself may continue the log.
      const byBob = await push(log, bob, "v2only");
      const viaBob = verified(await verifyWsLog(byBob, o));
      expect([viaBob.pending!.seq, viaBob.head.seq, viaBob.servedHead.seq]).toEqual([2, 1, 3]);
      const byNew = await push(log, alice1, "v2only");
      expect(verified(await verifyWsLog(byNew, o)).servedHead.seq).toBe(3);
      // A removed member's entry is refused whether or not a rotate is pending.
      const removed = await push(await push([], alice0, "genesis", { epoch: 0, wsPubKid: K0, wskCommit: C0, member: await rec("u_alice", alice0, KA, 1) }), alice0, "add", { member: await rec("u_bob", bob, KB, 2) });
      const rm = await push(removed, alice0, "remove", { uref: U["u_bob"]! });
      const rot = await rotate(rm, alice1, { wraps: [["u_alice", alice1, KA2]], removed: ["u_bob"] });
      const afterBob = await push(rot, bob, "v2only");
      await expectWsError(verifyWsLog(afterBob, opts({ idHist: hist(false), leakedFrom: leakedFrom() })), "superseded_signer");
    });

    it("an invalid rotate is refused before it can raise a prompt (pending only after every other check)", async () => {
      let base = await push([], alice0, "genesis", { epoch: 0, wsPubKid: K0, wskCommit: C0, member: await rec("u_alice", alice0, KA, 1) });
      base = await push(base, alice0, "add", { member: await rec("u_bob", bob, KB, 2) });
      const o = opts({ idHist: hist(false), leakedFrom: leakedFrom() });
      // Control: the valid rotate is pending.
      expect(verified(await verifyWsLog(await rotate(base, alice1, { wraps: [["u_alice", alice1, KA2], ["u_bob", bob, KB]] }), o)).pending).not.toBeNull();
      const bad: Record<string, [WsLogEntry[], string]> = {
        "wraps a stranger": [await rotate(base, alice1, { wraps: [["u_alice", alice1, KA2], ["u_bob", bob, KB], ["u_mallory", null, KD]] }), "wraps_non_keyholder"],
        "skips an epoch": [await rotate(base, alice1, { epoch: 9, kid: K2, wraps: [["u_alice", alice1, KA2], ["u_bob", bob, KB]], keyring: [0] }), "epoch_gap"],
        "forgets a keyholder": [await rotate(base, alice1, { wraps: [["u_alice", alice1, KA2]] }), "bad_rotate"],
        "names an unknown epoch in its keyring": [await rotate(base, alice1, { wraps: [["u_alice", alice1, KA2], ["u_bob", bob, KB]], keyring: [3] }), "bad_rotate"],
        "restates bob's identity as someone else's": [await rotate(base, alice1, { wraps: [["u_alice", alice1, KA2], ["u_bob", mallory, KB]] }), "bad_rotate"],
        "takes bob's identity for alice": [await rotate(base, alice1, { wraps: [["u_alice", bob, KA2], ["u_bob", bob, KB]] }), "bad_rotate"],
      };
      for (const [name, [log, code]] of Object.entries(bad)) {
        await expect(verifyWsLog(log, o), name).rejects.toMatchObject({ code });
      }
    });

    it("a rotate that restates an identity against this device's history is member_key_changed, as an add would be", async () => {
      const t = await team();
      const log = await fullRotate(t);
      const histBob = { u_bob: [{ idFp: bob.idFp, fromSeq: 0 }, { idFp: carol.idFp, fromSeq: 3 }] };
      await expectWsError(verifyWsLog(log, opts({ idHist: histBob })), "member_key_changed");
      // Control: history that agrees verifies, and the same for a rewrap.
      verified(await verifyWsLog(log, opts({ idHist: { u_bob: [{ idFp: bob.idFp, fromSeq: 0 }] } })));
      const rw = await push(t, alice0, "rewrap", {
        wskCommit: C0, keyringEpochs: [], heldBack: [],
        wraps: [await rec("u_alice", alice0, KA, 60), await rec("u_bob", bob, KB, 61), await rec("u_carol", carol, KC, 62)],
      });
      await expectWsError(verifyWsLog(rw, opts({ idHist: { u_bob: [{ idFp: carol.idFp, fromSeq: 0 }] } })), "member_key_changed");
    });

    it("your own devices apply the new identity at once through self.leakedPredecessors", async () => {
      const log = await leakedRotate();
      const v = verified(await verifyWsLog(log, opts({ self: ownSelf(1) })));
      expect(v.pending).toBeNull();
      expect(v.epoch).toBe(1);
      expect(v.members.find((m) => m.userId === "u_alice")!.idFp).toBe(alice1.idFp);
      // Without the recorded predecessor your own old entries are not yours.
      await expectWsError(verifyWsLog(log, opts({ self: { identity: alice1, homes: [] } })), "signer_mismatch");
    });

    it("leaked_predecessor_freeze_applies_in_every_workspace: the replaced identity cannot sign past freezeSeq", async () => {
      const t = await team(); // seq 0..2, all by alice0
      // The device re-keyed having seen seq 2; an entry the leaked key signs at seq 3 is not alice's.
      const forged = await fullRotate(t);
      await expectWsError(verifyWsLog(forged, opts({ self: ownSelf(2) })), "superseded_signer");
      // Control: the same entry before the freeze (the device observed seq 3) is accepted.
      verified(await verifyWsLog(forged, opts({ self: ownSelf(3) })));
      // An add by the replaced identity after the freeze is refused the same way.
      const add = await push(t, alice0, "add", { member: await rec("u_mallory", null, KD, 9) });
      await expectWsError(verifyWsLog(add, opts({ self: ownSelf(2) })), "superseded_signer");
      // The freezeSeq is required and validated.
      await expectWsError(
        verifyWsLog(t, opts({ self: { identity: alice1, homes: [], leakedPredecessors: [{ idFp: alice0.idFp } as never] } })),
        "malformed",
      );
    });

    it("home workspace after a leaked re-key: entry 0 by the replaced identity is accepted through leakedPredecessor, and refused after the freeze", async () => {
      const home = await homeCommitment("u_alice", WS);
      let log = await push([], alice0, "genesis", { epoch: 0, wsPubKid: K0, wskCommit: C0, member: await rec("u_alice", alice0, KA, 1) });
      log = await push(log, alice0, "v2only");
      const selfNew = { ...ownSelf(1), homes: [home] };
      const v = verified(await verifyWsLog(log, opts({ self: selfNew })));
      expect(v.isHome).toBe(true);
      // Control: without the recorded predecessor entry 0 is foreign.
      await expectWsError(
        verifyWsLog(log, opts({ self: { identity: alice1, homes: [home] } })),
        "home_foreign_genesis",
      );
      // The new identity continues the home log.
      const cont = await rotate(log, alice1, { wraps: [["u_alice", alice1, KA2]] });
      expect(verified(await verifyWsLog(cont, opts({ self: selfNew }))).epoch).toBe(1);
      // After the freeze the replaced identity's entries are refused; before it they count.
      const after = await push(log, alice0, "v2only");
      verified(await verifyWsLog(after, opts({ self: { ...selfNew, leakedPredecessors: [{ idFp: alice0.idFp, freezeSeq: 2 }] } })));
      await expectWsError(verifyWsLog(after, opts({ self: selfNew })), "superseded_signer");
      // The explicit `frozen` option still works as before.
      await expectWsError(
        verifyWsLog(after, opts({ self: { ...selfNew, leakedPredecessors: [{ idFp: alice0.idFp, freezeSeq: 9 }] }, frozen: { [alice0.idFp]: 1 } })),
        "superseded_signer",
      );
    });

    it("home workspaces name nobody else in rotate lists", async () => {
      const home = await homeCommitment("u_alice", WS);
      const selfOld = { identity: alice0, homes: [home] };
      let log = await push([], alice0, "genesis", { epoch: 0, wsPubKid: K0, wskCommit: C0, member: await rec("u_alice", alice0, KA, 1) });
      log = await rotate(log, alice0, { wraps: [["u_alice", alice0, KA]], removed: ["u_bob"] });
      await expectWsError(verifyWsLog(log, opts({ self: selfOld })), "home_ws_second_keyholder");
    });

    it("leakedPredecessor survives a longer chain: a co-member sees it on the head statement and gets pending, not a hostile-log code", async () => {
      const KID = kidOf("enc-key");
      const s0 = await createIdStatement(alice1, { prev: null, encKid: KID, homes: [], leakedPredecessor: alice0.idFp });
      const homeC = await homeCommitment("u_alice", "ws_home");
      const s1 = await createIdStatement(alice1, { prev: s0, encKid: KID, homes: [homeC] });
      expect(s1.leakedPredecessor).toBe(alice0.idFp);
      const r = await verifyMemberStatement(s1, { userId: "u_alice", encKid: KID, provider, pinned: { idFp: alice0.idFp, stmtSeq: 0 } });
      expect(r.leakedPredecessor).toBe(alice0.idFp);
      const log = await leakedRotate();
      const lf = r.leakedPredecessor ? { [r.idFp]: r.leakedPredecessor } : {};
      expect(verified(await verifyWsLog(log, opts({ leakedFrom: lf, idHist: hist(false) }))).pending).not.toBeNull();
    });
  });

  it("acceptance: a keyholder who holds everyone back, and a held victim who counter-rotates from old keys", async () => {
    // alice, bob, carol hold epoch 0. carol (M) rotates to epoch 1 wrapping only herself.
    const t = await team();
    const garbage = await rotate(t, carol, { wraps: [["u_carol", carol, KC]], heldBack: ["u_alice", "u_bob"] });
    const v1 = verified(await verifyWsLog(garbage, opts()));
    expect(v1.members.filter((m) => m.held).map((m) => m.userId).sort()).toEqual(["u_alice", "u_bob"]);
    // Held victims may sign nothing but a rotate: not an add, a remove or a rewrap.
    for (const type of ["add", "remove", "rewrap"] as const) {
      const extra: Extra = type === "add"
        ? { member: await rec("u_mallory", null, KD, 9) }
        : type === "remove" ? { uref: U["u_carol"]! }
        : { wskCommit: C1, keyringEpochs: [], heldBack: [], wraps: [await rec("u_alice", alice0, KA, 9)] };
      await expectWsError(verifyWsLog(await push(garbage, alice0, type, extra), opts()), "signer_not_keyholder");
    }
    // alice counter-rotates from her epoch-0 keys: epoch 2, keyring without the garbage epoch, M dropped, bob held back.
    const counter = await rotate(garbage, alice0, {
      epoch: 2, kid: K2, commit: C2, keyring: [0],
      wraps: [["u_alice", alice0, KA]], heldBack: ["u_bob"], removed: ["u_carol"],
    });
    const v2 = verified(await verifyWsLog(counter, opts()));
    expect([v2.epoch, v2.keyringEpochs]).toEqual([2, [0]]);
    expect(v2.members.map((m) => [m.userId, m.held])).toEqual(expect.arrayContaining([["u_alice", false], ["u_bob", true]]));
    expect(v2.members.some((m) => m.userId === "u_carol")).toBe(false);
    // She may not wrap another held victim herself (prior keyholders only); she re-grants bob afterwards.
    const wrapsBob = await rotate(garbage, alice0, {
      epoch: 2, kid: K2, commit: C2, keyring: [0], wraps: [["u_alice", alice0, KA], ["u_bob", bob, KB]], removed: ["u_carol"],
    });
    await expectWsError(verifyWsLog(wrapsBob, opts()), "wraps_non_keyholder");
    const regrant = await push(counter, alice0, "add", { member: await rec("u_bob", bob, KB, 70) });
    expect(verified(await verifyWsLog(regrant, opts())).members.find((m) => m.userId === "u_bob")!.held).toBe(false);
    // A held victim cannot rotate while someone else is unaccounted for, and must wrap itself.
    await expectWsError(
      verifyWsLog(await rotate(garbage, alice0, { epoch: 2, kid: K2, commit: C2, keyring: [0], wraps: [["u_alice", alice0, KA]] }), opts()),
      "bad_rotate",
    );
    // The ex-member R, removed by an admin, cannot rotate or sign anything after the remove entry.
    const removed = await push(t, alice0, "remove", { uref: U["u_carol"]! });
    const rRotates = await rotate(removed, carol, {
      wraps: [["u_carol", carol, KC]], heldBack: ["u_alice", "u_bob"],
    });
    await expectWsError(verifyWsLog(rRotates, opts()), "superseded_signer");
    // Dropped by a rotate, R is no keyholder at all.
    const dropped = await rotate(removed, alice0, { wraps: [["u_alice", alice0, KA], ["u_bob", bob, KB]], removed: ["u_carol"] });
    const afterDrop = await rotate(dropped, carol, {
      epoch: 2, kid: K2, commit: C2, keyring: [0], wraps: [["u_carol", carol, KC]], heldBack: ["u_alice", "u_bob"],
    });
    await expectWsError(verifyWsLog(afterDrop, opts()), "signer_not_keyholder");
  });

  it("idfp_reused: one identity cannot be bound under two urefs", async () => {
    const t = await team();
    const twice = await push(t, alice0, "add", { member: { uref: U["u_mallory"]!, idFp: bob.idFp, encKid: KD, wrapHash: await wh(5) } });
    await expectWsError(verifyWsLog(twice, opts()), "idfp_reused");
    // Control: a fresh identity is fine, and one holder re-granted under its own uref is not a reuse.
    verified(await verifyWsLog(await push(t, alice0, "add", { member: await rec("u_mallory", mallory, KD, 5) }), opts()));
    verified(await verifyWsLog(await push(t, alice0, "add", { member: await rec("u_bob", bob, KB, 6) }), opts()));
    // The same through a bind and through a migrated listing.
    let g = await push([], alice0, "genesis", { epoch: 0, wsPubKid: K0, member: await rec("u_alice", alice0, KA, 1) });
    g = await push(g, alice0, "add", { member: await rec("u_bob", null, KB, 2) });
    g = await push(g, alice0, "add", { member: await rec("u_mallory", null, KD, 3) });
    const mac1 = await macKey(K0, 7);
    g = await push(g, alice0, "bind", { member: await rec("u_bob", bob, KB, 2), mac: mac1 });
    g = await push(g, alice0, "bind", { member: await rec("u_mallory", bob, KD, 3), mac: mac1 });
    await expectWsError(verifyWsLog(g, opts({ mac: mac1 })), "idfp_reused");
    const mig = await push([], alice0, "migrated", {
      epoch: 0, wsPubKid: K0, wrapIndexDigest: C0, basis: "pinned",
      wraps: [await rec("u_alice", alice0, KA, 1), await rec("u_bob", bob, KB, 2), await rec("u_mallory", bob, KD, 3)],
    });
    await expectWsError(verifyWsLog(mig, opts()), "idfp_reused");
  });

  it("a bind in a retired epoch whose MAC key this verifier lacks is recorded unproven and does not block an honest log", async () => {
    const m0 = await macKey(K0, 7);
    const m1 = await macKey(K1, 8);
    let log = await team();
    log = await push(log, alice0, "add", { member: await rec("u_mallory", null, KD, 4) });
    log = await push(log, alice0, "bind", { member: await rec("u_mallory", mallory, KD, 4), mac: m0 });
    log = await push(log, mallory, "v2only"); // signed in the retired epoch
    log = await rotate(log, alice0, {
      wraps: [["u_alice", alice0, KA], ["u_bob", bob, KB], ["u_carol", carol, KC], ["u_mallory", mallory, KD]],
    });
    log = await push(log, alice0, "rewrap", {
      wskCommit: C1, keyringEpochs: [], heldBack: [],
      wraps: [await rec("u_alice", alice0, KA, 11), await rec("u_bob", bob, KB, 12), await rec("u_carol", carol, KC, 13), await rec("u_mallory", mallory, KD, 14)],
    });
    // A device that still holds epoch 0 proves it.
    const full = verified(await verifyWsLog(log, opts({ macV2: [m0, m1] })));
    expect(full.members.find((m) => m.userId === "u_mallory")).toMatchObject({ idFp: mallory.idFp, idFpProven: true });
    // A device holding only the current epoch's key records it unproven; the log is not refused.
    const blind = verified(await verifyWsLog(log, opts({ macV2: [m1] })));
    expect(blind.members.find((m) => m.userId === "u_mallory")).toMatchObject({ idFp: mallory.idFp, idFpProven: false });
    expect(blind.members.find((m) => m.userId === "u_bob")!.idFpProven).toBe(true);
    // A bind that can be checked and fails is still no more than a claim, with no signing rights.
    const m0wrong = await macKey(K0, 99);
    await expectWsError(verifyWsLog(log, opts({ macV2: [m0wrong, m1] })), "signer_not_keyholder");
  });

  it("a pin from before a rotation still detects a fork or rollback across it", async () => {
    const t = await team();
    const full = await fullRotate(t);
    const pin = { seq: 3, headHash: await wsLogEntryHash(full[3]!) };
    verified(await verifyWsLog(full, opts({ pin })));
    await expectWsError(verifyWsLog(t, opts({ pin })), "log_rollback");
    const fork = await rotate(t, alice0, { wraps: [["u_alice", alice0, KA], ["u_bob", bob, KB]], heldBack: ["u_carol"] });
    await expectWsError(verifyWsLog(fork, opts({ pin })), "log_fork");
  });
});

// ── Planning ──────────────────────────────────────────────────────

describe("workspace key rotation: member selection", () => {
  let alice: IdentityKey;
  let bob: IdentityKey;
  let carol: IdentityKey;
  let erin: IdentityKey;
  let U: Record<string, string>;
  const K0 = kidOf("ws-key-0");
  const KA = kidOf("enc-alice");
  const KB = kidOf("enc-bob");
  const KC = kidOf("enc-carol");
  const KD = kidOf("enc-dave");
  const KE = kidOf("enc-erin");
  let C0: string;

  beforeAll(async () => {
    [alice, bob, carol, erin] = await Promise.all([
      identityFor("u_alice", 11), identityFor("u_bob", 21), identityFor("u_carol", 31), identityFor("u_erin", 51),
    ]);
    U = {};
    for (const u of ["u_alice", "u_bob", "u_carol", "u_dave", "u_erin", "u_ghost"]) U[u] = await urefOf(u);
    C0 = await wskCommit(WS, K0, new Uint8Array(32).fill(1));
  });

  const rec = async (userId: string, id: IdentityKey | null, encKid: string, n: number): Promise<WsLogMemberRecord> => ({
    uref: U[userId]!, idFp: id ? id.idFp : null, encKid, wrapHash: await wh(n),
  });
  async function push(log: WsLogEntry[], by: IdentityKey, type: CreateWsLogEntryInput["type"], extra: Partial<CreateWsLogEntryInput> = {}): Promise<WsLogEntry[]> {
    return [...log, await createWsLogEntry(by, { wsId: WS, log, signerUref: U[by.userId]!, type, ...extra })];
  }
  const vopts = (extra: Partial<VerifyWsLogOptions> = {}): VerifyWsLogOptions => ({ wsId: WS, provider, urefs: U, allowRotate: true, ...extra });

  /** alice (genesis), bob, carol added by alice; dave with no identity yet. */
  async function team(): Promise<WsLogEntry[]> {
    let log = await push([], alice, "genesis", { epoch: 0, wsPubKid: K0, wskCommit: C0, member: await rec("u_alice", alice, KA, 1) });
    log = await push(log, alice, "add", { member: await rec("u_bob", bob, KB, 2) });
    log = await push(log, alice, "add", { member: await rec("u_carol", carol, KC, 3) });
    log = await push(log, alice, "add", { member: await rec("u_dave", null, KD, 4) });
    return log;
  }
  const roster = (over: Record<string, Partial<RosterMember>> = {}): RosterMember[] => {
    const base: Record<string, RosterMember> = {
      u_alice: { uref: U["u_alice"]!, idFp: alice.idFp, encKid: KA, state: "pinned" },
      u_bob: { uref: U["u_bob"]!, idFp: bob.idFp, encKid: KB, state: "pinned" },
      u_carol: { uref: U["u_carol"]!, idFp: carol.idFp, encKid: KC, state: "pinned" },
      u_dave: { uref: U["u_dave"]!, idFp: null, encKid: KD, state: "pinned" },
    };
    return Object.entries(base).filter(([k]) => over[k] !== null as unknown).map(([k, r]) => ({ ...r, ...(over[k] ?? {}) }));
  };
  async function input(extra: Partial<PlanInput> = {}, log?: WsLogEntry[]): Promise<PlanInput> {
    const l = log ?? (await team());
    return {
      mode: "ordinary",
      log: await verifyWsLog(l, vopts()),
      self: { uref: U["u_alice"]!, idFp: alice.idFp, encKid: KA },
      roster: roster(),
      ...extra,
    };
  }
  const plan = (r: ReturnType<typeof planRotation>) => {
    if (!r.ok) throw new Error(`refused: ${JSON.stringify(r.refusal)}`);
    return r.plan;
  };
  const wrapped = (p: ReturnType<typeof plan>) => p.wraps.map((w) => w.uref).sort();
  const sorted = (...users: string[]) => users.map((u) => U[u]!).sort();

  it("ordinary mode: pinned wrapped; first contact and idFp null wrapped; the signer is always wrapped", async () => {
    const p = plan(planRotation(await input({ roster: roster({ u_carol: { state: "first_contact" } }) })));
    expect(wrapped(p)).toEqual(sorted("u_alice", "u_bob", "u_carol", "u_dave"));
    expect(p.heldBack).toEqual([]);
    expect(p.wraps.find((w) => w.uref === U["u_dave"])).toEqual({ uref: U["u_dave"], idFp: null, encKid: KD });
    // The record carries the log's bound identity, not whatever the roster shows.
    expect(p.wraps.find((w) => w.uref === U["u_bob"])).toEqual({ uref: U["u_bob"], idFp: bob.idFp, encKid: KB });
  });

  it("member_key_changed, stale vault, a changed idFp and a member held back before are held back", async () => {
    const p1 = plan(planRotation(await input({
      roster: roster({ u_bob: { state: "key_changed" }, u_carol: { state: "stale" } }),
    })));
    expect(p1.heldBack).toEqual([
      { uref: U["u_bob"], reason: "key_changed" },
      { uref: U["u_carol"], reason: "stale" },
    ]);
    // The roster shows another identity than the log binds for bob: held back whatever the local state says.
    const p2 = plan(planRotation(await input({ roster: roster({ u_bob: { idFp: erin.idFp } }) })));
    expect(p2.heldBack).toEqual([{ uref: U["u_bob"], reason: "key_changed" }]);
    // After a rotation that held carol back, the next one cannot wrap her either.
    const held = await push(await team(), alice, "rotate", {
      epoch: 1, wsPubKid: kidOf("ws-key-1"), wskCommit: C0,
      wraps: [await rec("u_alice", alice, KA, 5), await rec("u_bob", bob, KB, 6), await rec("u_dave", null, KD, 7)],
      heldBack: [U["u_carol"]!], removed: [], keyringEpochs: [0],
    });
    const p3 = plan(planRotation(await input({}, held)));
    expect(p3.heldBack).toEqual([{ uref: U["u_carol"], reason: "held_before" }]);
    expect(wrapped(p3)).toEqual(sorted("u_alice", "u_bob", "u_dave"));
  });

  it("index entries nobody logged are removed; roster members the log does not list are never wrapped", async () => {
    const p = plan(planRotation(await input({
      wrapIndex: [U["u_alice"]!, U["u_bob"]!, U["u_ghost"]!],
      roster: [...roster(), { uref: U["u_erin"]!, idFp: erin.idFp, encKid: KE, state: "pinned" }],
    })));
    expect(p.commitRemoved).toEqual([U["u_ghost"]]);
    expect(p.entryRemoved).toEqual([]);
    expect(p.notLogged).toEqual([U["u_erin"]]);
    expect(wrapped(p)).not.toContain(U["u_erin"]);
  });

  it("a logged keyholder missing from the roster is refused with names unless an admin removed them or the user confirmed", async () => {
    const r = roster({ u_carol: null as unknown as Partial<RosterMember> });
    const refused = planRotation(await input({ roster: r }));
    expect(refused).toEqual({ ok: false, refusal: { code: "unconfirmed_absent", urefs: [U["u_carol"]] } });
    // Confirmed by the user.
    const c = plan(planRotation(await input({ roster: r, confirmedAbsent: new Set([U["u_carol"]!]) })));
    expect(c.entryRemoved).toEqual([U["u_carol"]]);
    expect(c.commitRemoved).toEqual([]);
    // Named by an admin's remove entry in the log.
    const removed = await push(await team(), alice, "remove", { uref: U["u_carol"]! });
    const a = plan(planRotation(await input({ roster: r }, removed)));
    expect(a.entryRemoved).toEqual([U["u_carol"]]);
    expect(wrapped(a)).not.toContain(U["u_carol"]);
    // Even still on the roster, a removed member is not wrapped.
    const still = plan(planRotation(await input({}, removed)));
    expect(still.entryRemoved).toEqual([U["u_carol"]]);
  });

  it("a plan, turned into an entry, is a rotation the verifier accepts", async () => {
    const t = await team();
    const removed = await push(t, alice, "remove", { uref: U["u_carol"]! });
    const p = plan(planRotation(await input({
      roster: roster({ u_carol: null as unknown as Partial<RosterMember>, u_bob: { state: "stale" } }),
      wrapIndex: [U["u_ghost"]!],
    }, removed)));
    const e = await createWsLogEntry(alice, {
      wsId: WS, log: removed, type: "rotate", signerUref: U["u_alice"]!,
      epoch: 1, wsPubKid: kidOf("ws-key-1"), wskCommit: C0,
      wraps: await Promise.all(p.wraps.map(async (w, n) => ({ ...w, wrapHash: await wh(80 + n) }))),
      heldBack: p.heldBack.map((h) => h.uref), removed: p.entryRemoved, keyringEpochs: [0],
    });
    const v = verified(await verifyWsLog([...removed, e], vopts()));
    expect(v.members.filter((m) => m.held).map((m) => m.userId)).toEqual(["u_bob"]);
    expect(v.members.map((m) => m.userId).sort()).toEqual(["u_alice", "u_bob", "u_dave"]);
  });

  it("planRewrap: a logged keyholder the roster no longer shows is held back, not refused", async () => {
    const r = roster({ u_carol: null as unknown as Partial<RosterMember> });
    const p = plan(planRewrap(await input({ roster: r })));
    expect(p.heldBack).toEqual([{ uref: U["u_carol"], reason: "not_on_roster" }]);
    expect(p.entryRemoved).toEqual([]);
    expect(p.commitRemoved).toEqual([]);
    const t = await team();
    const e = await createWsLogEntry(alice, {
      wsId: WS, log: t, type: "rewrap", signerUref: U["u_alice"]!,
      wskCommit: C0, keyringEpochs: [], heldBack: p.heldBack.map((h) => h.uref),
      wraps: await Promise.all(p.wraps.map(async (w, n) => ({ ...w, wrapHash: await wh(90 + n) }))),
    });
    verified(await verifyWsLog([...t, e], vopts()));
  });

  it("an unlogged workspace is not rotated: ordinary mode asks for a migrated entry, leaked mode falls back", async () => {
    const absent = await verifyWsLog(null, vopts());
    expect(planRotation(await input({ log: absent }))).toEqual({
      ok: false, refusal: { code: "unlogged_workspace", fallback: "migrated_first" },
    });
    expect(planRotation(await input({ log: absent, mode: "leaked" }))).toEqual({
      ok: false, refusal: { code: "leaked_unlogged_workspace", fallback: "self_regrant" },
    });
    expect(planRewrap(await input({ log: absent, mode: "leaked" })).ok).toBe(false);
  });

  it("leaked mode holds back first contact, idFp null and unvouched members; vouched or confirmed ones are wrapped", async () => {
    // alice signs everything here, so nobody but alice is vouched by the log.
    const base = await input({ mode: "leaked", roster: roster({ u_carol: { state: "first_contact" } }) });
    const p = plan(planRotation(base));
    expect(wrapped(p)).toEqual(sorted("u_alice"));
    expect(p.heldBack).toEqual([
      { uref: U["u_bob"], reason: "unvouched" },
      { uref: U["u_carol"], reason: "first_contact" },
      { uref: U["u_dave"], reason: "first_contact" },
    ]);
    // Vouched (log or a local pin) and pinned: wrapped. First contact still needs a confirmation.
    const v = plan(planRotation({ ...base, vouched: new Set([U["u_bob"]!, U["u_carol"]!]) }));
    expect(wrapped(v)).toEqual(sorted("u_alice", "u_bob"));
    // Confirmed by name: wrapped whatever the reason.
    const c = plan(planRotation({ ...base, confirmed: new Set([U["u_carol"]!, U["u_dave"]!]) }));
    expect(wrapped(c)).toEqual(sorted("u_alice", "u_carol", "u_dave"));
    // Confirmation never lifts a D8 or a stale vault.
    const k = plan(planRotation({
      ...base, roster: roster({ u_bob: { state: "key_changed" }, u_carol: { state: "stale" } }),
      confirmed: new Set([U["u_bob"]!, U["u_carol"]!]),
    }));
    expect(k.heldBack.map((h) => h.reason)).toEqual(expect.arrayContaining(["key_changed", "stale"]));
    expect(wrapped(k)).not.toContain(U["u_bob"]);
  });

  it("vouchedUrefs: trust chains from the pinned urefs and yourself, never through the leaked identity", async () => {
    // alice is the leaked identity. She adds bob and carol (carol a sockpuppet); carol adds dave; bob adds erin.
    let log = await push([], alice, "genesis", { epoch: 0, wsPubKid: K0, wskCommit: C0, member: await rec("u_alice", alice, KA, 1) });
    log = await push(log, alice, "add", { member: await rec("u_bob", bob, KB, 2) });
    log = await push(log, alice, "add", { member: await rec("u_carol", carol, KC, 3) });
    log = await push(log, carol, "add", { member: await rec("u_dave", null, KD, 4) });
    log = await push(log, bob, "add", { member: await rec("u_erin", erin, KE, 5) });
    const verification = await verifyWsLog(log, vopts());
    const v = (pinned: string[], self: string) =>
      vouchedUrefs(log, verification, { leakedIdFp: alice.idFp, pinned: new Set(pinned.map((u) => U[u]!)), self: U[self]! });
    // You are the root; the leaked identity's own entries vouch for nobody.
    expect([...(await v([], "u_bob"))].sort()).toEqual(sorted("u_bob", "u_erin"));
    // Neither the sockpuppet nor anyone it adds is vouched (this was the transitive hole).
    const withoutPin = await v([], "u_bob");
    expect(withoutPin.has(U["u_carol"]!) || withoutPin.has(U["u_dave"]!)).toBe(false);
    // A local pin on carol makes her a root, and then what she adds follows.
    expect([...(await v(["u_carol"], "u_bob"))].sort()).toEqual(sorted("u_bob", "u_carol", "u_dave", "u_erin"));
    // The leaked identity itself, as the caller, still vouches for nobody by signing.
    expect([...(await v([], "u_alice"))]).toEqual([U["u_alice"]]);
  });

  it("vouchedUrefs ignores a pending rotate and anything after it (only the applied prefix counts)", async () => {
    const alice1 = await identityFor("u_alice", 12);
    let log = await team();
    log = await push(log, alice1, "rotate", {
      epoch: 1, wsPubKid: kidOf("ws-key-1"), wskCommit: C0,
      wraps: [await rec("u_alice", alice1, KA, 5), await rec("u_bob", bob, KB, 6), await rec("u_carol", carol, KC, 7), await rec("u_dave", null, KD, 8)],
      heldBack: [], removed: [], keyringEpochs: [0],
    });
    log = await push(log, alice1, "add", { member: await rec("u_erin", erin, KE, 9) });
    const pendingView = await verifyWsLog(log, vopts({ leakedFrom: { [alice1.idFp]: alice.idFp }, idHist: { u_alice: [{ idFp: alice.idFp, fromSeq: 0 }] } }));
    expect(verified(pendingView).pending).not.toBeNull();
    const args = { leakedIdFp: alice.idFp, pinned: new Set<string>(), self: U["u_alice"]! };
    expect([...(await vouchedUrefs(log, pendingView, args))]).toEqual([U["u_alice"]]);
    const accepted = await verifyWsLog(log, vopts({
      leakedFrom: { [alice1.idFp]: alice.idFp },
      idHist: { u_alice: [{ idFp: alice.idFp, fromSeq: 0 }, { idFp: alice1.idFp, fromSeq: 4 }] },
    }));
    // Accepted: erin, introduced by the new identity, is vouched; the rotate's restated wrap set vouches for nobody.
    expect([...(await vouchedUrefs(log, accepted, args))].sort()).toEqual(sorted("u_alice", "u_erin"));
    expect([...(await vouchedUrefs(log, { state: "absent" }, args))]).toEqual([U["u_alice"]]);
  });

  it("a member whose identity rests on an unchecked bind counts as first contact; a roster key the log does not record holds them back", async () => {
    const t = await team();
    // The log records carol at KC; the roster offers a different key.
    const offered = roster({ u_carol: { encKid: kidOf("enc-other") } });
    const held = plan(planRotation(await input({ roster: offered })));
    expect(held.heldBack).toEqual([{ uref: U["u_carol"], reason: "key_changed" }]);
    expect(wrapped(held)).not.toContain(U["u_carol"]);
    // The same in leaked mode, and a state of "pinned" does not make it endorsed.
    const leakedHeld = plan(planRotation(await input({ roster: offered, mode: "leaked", vouched: new Set([U["u_carol"]!]) })));
    expect(leakedHeld.heldBack.find((h) => h.uref === U["u_carol"])).toEqual({ uref: U["u_carol"], reason: "key_changed" });
    // Confirming the identity (safety number) never changes which encryption key is wrapped: still held
    // back, in either mode. A changed key reaches the log through an add.
    for (const mode of ["ordinary", "leaked"] as const) {
      const confirmed = plan(planRotation(await input({ roster: offered, mode, confirmed: new Set([U["u_carol"]!]), vouched: new Set([U["u_carol"]!]) })));
      expect(confirmed.heldBack.find((h) => h.uref === U["u_carol"])).toEqual({ uref: U["u_carol"], reason: "key_changed" });
      expect(confirmed.wraps.find((w) => w.uref === U["u_carol"])).toBeUndefined();
      expect(JSON.stringify(confirmed.wraps)).not.toContain(kidOf("enc-other"));
    }
    const still = plan(planRotation(await input({
      roster: roster({ u_carol: { encKid: kidOf("enc-other"), state: "key_changed" } }), confirmed: new Set([U["u_carol"]!]),
    })));
    expect(still.heldBack).toEqual([{ uref: U["u_carol"], reason: "key_changed" }]);
    // Control: the key the log records is wrapped to without a prompt.
    expect(wrapped(plan(planRotation(await input({}))))).toContain(U["u_carol"]);

    // Unproven identity: bound by a bind this verifier could not check (retired epoch, no key).
    const m0 = await macKey(K0, 7);
    let log = await push(t, alice, "add", { member: await rec("u_erin", null, KE, 6) });
    log = await push(log, alice, "bind", { member: await rec("u_erin", erin, KE, 6), mac: m0 });
    log = await push(log, alice, "rotate", {
      epoch: 1, wsPubKid: kidOf("ws-key-1"), wskCommit: await wskCommit(WS, kidOf("ws-key-1"), new Uint8Array(32).fill(9)),
      wraps: await Promise.all([
        rec("u_alice", alice, KA, 10), rec("u_bob", bob, KB, 11), rec("u_carol", carol, KC, 12), rec("u_dave", null, KD, 13), rec("u_erin", erin, KE, 14),
      ]),
      heldBack: [], removed: [], keyringEpochs: [0],
    });
    const blind = await verifyWsLog(log, vopts());
    const erinM = verified(blind).members.find((m) => m.userId === "u_erin")!;
    expect([erinM.idFp, erinM.idFpProven]).toEqual([erin.idFp, false]);
    const rosterErin: RosterMember[] = [...roster(), { uref: U["u_erin"]!, idFp: erin.idFp, encKid: KE, state: "pinned" }];
    const ordinary = plan(planRotation(await input({ log: blind, roster: rosterErin })));
    expect(wrapped(ordinary)).toContain(U["u_erin"]); // ordinary mode wraps, with the first-contact chip
    const inLeaked = plan(planRotation(await input({ log: blind, roster: rosterErin, mode: "leaked", vouched: new Set([U["u_erin"]!, U["u_bob"]!, U["u_carol"]!, U["u_dave"]!]) })));
    expect(inLeaked.heldBack.find((h) => h.uref === U["u_erin"])).toEqual({ uref: U["u_erin"], reason: "first_contact" });
    expect(wrapped(plan(planRotation(await input({ log: blind, roster: rosterErin, mode: "leaked", confirmed: new Set([U["u_erin"]!]) }))))).toContain(U["u_erin"]);
  });

  it("auto-rotation never runs on rotation_due alone: names are shown, and repeated flags change nothing", async () => {
    const t = await team();
    const v = await verifyWsLog(t, vopts());
    const without = [U["u_alice"]!, U["u_bob"]!, U["u_dave"]!];
    const a = rotationCorroboration(v, without, true);
    expect(a).toEqual({ missing: [U["u_carol"]], corroborated: [], needsPrompt: [U["u_carol"]], auto: false });
    // Raising the flag again and again is the same answer, and it consumes nothing.
    for (let n = 0; n < 5; n++) expect(rotationCorroboration(v, without, true).auto).toBe(false);
    // No missing member at all: nothing to do even when the flag is set.
    expect(rotationCorroboration(v, [...without, U["u_carol"]!], true)).toMatchObject({ missing: [], auto: false });
    // An admin's remove entry corroborates it.
    const rv = await verifyWsLog(await push(t, alice, "remove", { uref: U["u_carol"]! }), vopts());
    expect(rotationCorroboration(rv, without, true)).toMatchObject({ corroborated: [U["u_carol"]], needsPrompt: [], auto: true });
    expect(rotationCorroboration(rv, without, false).auto).toBe(false);
    // One corroborated and one not: still asks.
    const mixed = rotationCorroboration(rv, [U["u_alice"]!, U["u_dave"]!], true);
    expect(mixed).toMatchObject({ corroborated: [U["u_carol"]], needsPrompt: [U["u_bob"]], auto: false });
    expect(rotationCorroboration({ state: "absent" }, [], true).auto).toBe(false);
  });

  it("a plan refuses while the log holds an entry that waits for an identity acceptance", async () => {
    const pendingLog = await (async () => {
      const alice1 = await identityFor("u_alice", 12);
      const l = await push(await team(), alice1, "rotate", {
        epoch: 1, wsPubKid: kidOf("ws-key-1"), wskCommit: C0,
        wraps: [await rec("u_alice", alice1, KA, 5), await rec("u_bob", bob, KB, 6), await rec("u_carol", carol, KC, 7), await rec("u_dave", null, KD, 8)],
        heldBack: [], removed: [], keyringEpochs: [0],
      });
      return verifyWsLog(l, vopts({ leakedFrom: { [alice1.idFp]: alice.idFp }, idHist: { u_alice: [{ idFp: alice.idFp, fromSeq: 0 }] } }));
    })();
    expect(verified(pendingLog).pending).not.toBeNull();
    expect(planRotation(await input({ log: pendingLog }))).toEqual({ ok: false, refusal: { code: "pending_identity_change" } });
  });

  it("only a current, unheld keyholder can plan", async () => {
    const i = await input();
    expect(planRotation({ ...i, self: { uref: U["u_erin"]!, idFp: erin.idFp, encKid: KE } })).toEqual({
      ok: false, refusal: { code: "signer_not_keyholder" },
    });
  });
});

// ── A wrap against the log, with real keys ────────────────────────

describe("workspace key rotation: wraps against the log", () => {
  let alice: IdentityKey;
  let bob: IdentityKey;
  let dave: IdentityKey;
  let priv0: string;
  let priv1: string;
  let kid0: string;
  let kid1: string;
  const wsk0 = new Uint8Array(32).fill(0x11);
  const wsk1 = new Uint8Array(32).fill(0x22);
  const KA = kidOf("enc-alice");
  const KB = kidOf("enc-bob");
  const KD = kidOf("enc-dave");
  let U: Record<string, string>;
  let pair0: CryptoKeyPair;
  let pair1: CryptoKeyPair;

  beforeAll(async () => {
    [alice, bob, dave] = await Promise.all([identityFor("u_alice", 11), identityFor("u_bob", 21), identityFor("u_dave", 41)]);
    [pair0, pair1] = await Promise.all([generateKeypair(), generateKeypair()]);
    priv0 = await exportPrivateKeyPkcs8(pair0.privateKey);
    priv1 = await exportPrivateKeyPkcs8(pair1.privateKey);
    kid0 = await computeKidForKey(pair0.publicKey);
    kid1 = await computeKidForKey(pair1.publicKey);
    U = {};
    for (const u of ["u_alice", "u_bob", "u_dave"]) U[u] = await urefOf(u);
  }, 60_000);

  const rec = async (userId: string, id: IdentityKey | null, encKid: string, n: number): Promise<WsLogMemberRecord> => ({
    uref: U[userId]!, idFp: id ? id.idFp : null, encKid, wrapHash: await wh(n),
  });
  async function push(log: WsLogEntry[], by: IdentityKey, type: CreateWsLogEntryInput["type"], extra: Partial<CreateWsLogEntryInput> = {}): Promise<WsLogEntry[]> {
    return [...log, await createWsLogEntry(by, { wsId: WS, log, signerUref: U[by.userId]!, type, ...extra })];
  }
  const vopts = (extra: Partial<VerifyWsLogOptions> = {}): VerifyWsLogOptions => ({ wsId: WS, provider, urefs: U, allowRotate: true, ...extra });

  /** A generation-1 workspace: epoch 0 under kid0, no commitment, then alice and bob. */
  async function gen1(): Promise<WsLogEntry[]> {
    let log = await push([], alice, "genesis", { epoch: 0, wsPubKid: kid0, member: await rec("u_alice", alice, KA, 1) });
    log = await push(log, alice, "add", { member: await rec("u_bob", bob, KB, 2) });
    return log;
  }
  async function rotated(): Promise<WsLogEntry[]> {
    return push(await gen1(), alice, "rotate", {
      epoch: 1, wsPubKid: kid1, wskCommit: await wskCommit(WS, kid1, wsk1),
      wraps: [await rec("u_alice", alice, KA, 5), await rec("u_bob", bob, KB, 6)],
      heldBack: [], removed: [], keyringEpochs: [0],
    });
  }
  async function newWrap() {
    const old = await decodeWorkspaceWrapV3(priv0); // the generation-1 wrap
    return decodeWorkspaceWrapV3(
      await encodeWorkspaceWrapV3(await rotateWorkspaceWrap(old, { epoch: 1, priv: priv1, wsk: wsk1 })),
    );
  }
  const mismatch = (p: Promise<unknown>) => expectWsError(p, "wrap_mismatch");

  it("a generation-1 wrap matches a log with no commitment, and becomes a keyring entry with priv and no wsk at the rotation", async () => {
    const before = verified(await verifyWsLog(await gen1(), vopts()));
    await verifyWrapAgainstLog(await decodeWorkspaceWrapV3(priv0), before);
    const after = verified(await verifyWsLog(await rotated(), vopts()));
    const w = await newWrap();
    expect(w.keyring).toHaveLength(1);
    expect(w.keyring[0]).toMatchObject({ epoch: 0, kid: kid0, priv: priv0 });
    expect(w.keyring[0]!.wsk).toBeUndefined();
    await verifyWrapAgainstLog(w, after);
    // The old wrap no longer matches the new head: the device holds its writes.
    await mismatch(verifyWrapAgainstLog(await decodeWorkspaceWrapV3(priv0), after));
  });

  it("refuses a wsk that is not the committed one, a stripped or padded keyring, and a downgrade", async () => {
    const after = verified(await verifyWsLog(await rotated(), vopts()));
    const good = await newWrap();
    await verifyWrapAgainstLog(good, after); // control
    // A keyholder handing this member another secret for the same epoch.
    await mismatch(verifyWrapAgainstLog({ ...good, cur: { ...good.cur, wsk: new Uint8Array(32).fill(0x23) } }, after));
    // The secret missing where the log has a commitment.
    await mismatch(verifyWrapAgainstLog({ ...good, cur: { ...good.cur, wsk: undefined } }, after));
    // Keyring stripped, or an epoch the log does not list added.
    await mismatch(verifyWrapAgainstLog({ ...good, keyring: [] }, after));
    await mismatch(verifyWrapAgainstLog({ ...good, keyring: [...good.keyring, { epoch: 7, kid: kid0, priv: priv0 }] }, after));
    // A keyring entry under another kid than the log's.
    await mismatch(verifyWrapAgainstLog({ ...good, keyring: [{ ...good.keyring[0]!, kid: kid1 }] }, after));
    // A secret for an epoch whose commitment the log never recorded.
    await mismatch(verifyWrapAgainstLog({ ...good, keyring: [{ ...good.keyring[0]!, wsk: wsk0 }] }, after));
    // No log at all.
    await mismatch(verifyWrapAgainstLog(good, { state: "absent" }));
  });

  it("an epoch-0 secret recorded by a rewrap is checked too (the upgrade path)", async () => {
    let log = await gen1();
    log = await push(log, alice, "rewrap", {
      wskCommit: await wskCommit(WS, kid0, wsk0), keyringEpochs: [], heldBack: [],
      wraps: [await rec("u_alice", alice, KA, 5), await rec("u_bob", bob, KB, 6)],
    });
    const v = verified(await verifyWsLog(log, vopts()));
    const wrap = await decodeWorkspaceWrapV3(await encodeWorkspaceWrapV3({ cur: { epoch: 0, priv: priv0, wsk: wsk0 }, keyring: [] }));
    await verifyWrapAgainstLog(wrap, v);
    await mismatch(verifyWrapAgainstLog({ ...wrap, cur: { ...wrap.cur, wsk: wsk1 } }, v));
    // A replayed generation-1 wrap (no wsk) is a downgrade once the log has the commitment.
    await mismatch(verifyWrapAgainstLog(await decodeWorkspaceWrapV3(priv0), v));
  });

  it("a log with a pending entry refuses every wrap (reason pending)", async () => {
    const alice1 = await identityFor("u_alice", 12);
    const base = await push([], alice, "genesis", { epoch: 0, wsPubKid: kid0, wskCommit: await wskCommit(WS, kid0, wsk0), member: await rec("u_alice", alice, KA, 1) });
    const withBob = await push(base, alice, "add", { member: await rec("u_bob", bob, KB, 2) });
    const rotatedLog = await push(withBob, alice1, "rotate", {
      epoch: 1, wsPubKid: kid1, wskCommit: await wskCommit(WS, kid1, wsk1),
      wraps: [await rec("u_alice", alice1, KA, 5), await rec("u_bob", bob, KB, 6)], heldBack: [], removed: [], keyringEpochs: [0],
    });
    const wrap = await decodeWorkspaceWrapV3(await encodeWorkspaceWrapV3({ cur: { epoch: 0, priv: priv0, wsk: wsk0 }, keyring: [] }));
    const pend = verified(await verifyWsLog(rotatedLog, vopts({ leakedFrom: { [alice1.idFp]: alice.idFp }, idHist: { u_alice: [{ idFp: alice.idFp, fromSeq: 0 }] } })));
    expect(pend.pending).not.toBeNull();
    const err = await expectWsError(verifyWrapAgainstLog(wrap, pend), "wrap_mismatch");
    expect(err.message).toContain("pending");
    // Control: before the rotate the same wrap verifies.
    await verifyWrapAgainstLog(wrap, verified(await verifyWsLog(withBob, vopts())));
  });

  it("a held-back member's older wrap verifies against what the log says that member carries", async () => {
    const w0 = new Uint8Array(32).fill(0x44);
    const w1 = new Uint8Array(32).fill(0x55);
    let log = await push([], alice, "genesis", { epoch: 0, wsPubKid: kid0, wskCommit: await wskCommit(WS, kid0, w0), member: await rec("u_alice", alice, KA, 1) });
    log = await push(log, alice, "add", { member: await rec("u_bob", bob, KB, 2) });
    log = await push(log, alice, "rotate", {
      epoch: 1, wsPubKid: kid1, wskCommit: await wskCommit(WS, kid1, w1),
      wraps: [await rec("u_alice", alice, KA, 3)], heldBack: [U["u_bob"]!], removed: [], keyringEpochs: [0],
    });
    const vl = verified(await verifyWsLog(log, vopts()));
    const bobM = vl.members.find((m) => m.userId === "u_bob")!;
    expect([bobM.held, bobM.wrapEpoch, bobM.wrapKeyringEpochs]).toEqual([true, 0, []]);
    const aliceM = vl.members.find((m) => m.userId === "u_alice")!;
    expect([aliceM.wrapEpoch, aliceM.wrapKeyringEpochs]).toEqual([1, [0]]);
    const bobsWrap = await decodeWorkspaceWrapV3(await encodeWorkspaceWrapV3({ cur: { epoch: 0, priv: priv0, wsk: w0 }, keyring: [] }));
    await verifyWrapAgainstLog(bobsWrap, vl, bobM);
    // Without the member record it is judged against the current epoch, as before.
    await mismatch(verifyWrapAgainstLog(bobsWrap, vl));
    // A tampered secret still fails against the member's own epoch.
    await mismatch(verifyWrapAgainstLog({ ...bobsWrap, cur: { ...bobsWrap.cur, wsk: w1 } }, vl, bobM));
    // And alice's wrap does not pass as bob's.
    const alicesWrap = await decodeWorkspaceWrapV3(await encodeWorkspaceWrapV3({
      cur: { epoch: 1, priv: priv1, wsk: w1 }, keyring: [{ epoch: 0, kid: kid0, wsk: w0, priv: priv0 }],
    }));
    await verifyWrapAgainstLog(alicesWrap, vl, aliceM);
    await mismatch(verifyWrapAgainstLog(alicesWrap, vl, bobM));
  });

  it("one secret serving two epochs is refused by verifyWrapAgainstLog too", async () => {
    const wsk = new Uint8Array(32).fill(0x33);
    let log = await push([], alice, "genesis", { epoch: 0, wsPubKid: kid0, wskCommit: await wskCommit(WS, kid0, wsk), member: await rec("u_alice", alice, KA, 1) });
    log = await push(log, alice, "rotate", {
      epoch: 1, wsPubKid: kid1, wskCommit: await wskCommit(WS, kid1, wsk),
      wraps: [await rec("u_alice", alice, KA, 2)], heldBack: [], removed: [], keyringEpochs: [0],
    });
    const vl = verified(await verifyWsLog(log, vopts()));
    // The commitments match (they bind the kid), so only the reuse rule stops it.
    const handBuilt = {
      form: "v3" as const,
      cur: { epoch: 1, priv: priv1, kid: kid1, wsk },
      keyring: [{ epoch: 0, kid: kid0, wsk, priv: priv0 }],
    };
    await mismatch(verifyWrapAgainstLog(handBuilt, vl));
    await verifyWrapAgainstLog({ ...handBuilt, keyring: [{ ...handBuilt.keyring[0]!, wsk: undefined, priv: priv0 }] }, { ...vl, epochs: vl.epochs.map((x) => (x.epoch === 0 ? { ...x, wskCommit: null } : x)) });
  });

  it("wmk from wsk: a kp forged from the old private exponent fails (generation-1 workspace rotated)", async () => {
    let log = await rotated();
    log = await push(log, alice, "add", { member: await rec("u_dave", null, KD, 8) });
    const v2 = await deriveWorkspaceMacKeyV2({ priv: priv1, wsk: wsk1 }, WS, kid1);
    // What anyone holding only the public key can compute: wmk from `d`.
    const fromD = await deriveWorkspaceMacKey(priv1, WS, kid1);
    const forged = await push(log, alice, "bind", { member: await rec("u_dave", dave, KD, 8), mac: fromD });
    const real = await push(log, alice, "bind", { member: await rec("u_dave", dave, KD, 8), mac: v2 });
    const idOf = (v: WsLogVerification) => verified(v).members.find((m) => m.userId === "u_dave")!.idFp;
    expect(idOf(await verifyWsLog(forged, vopts({ macV2: v2, mac: fromD })))).toBeNull();
    expect(idOf(await verifyWsLog(real, vopts({ macV2: v2, mac: fromD })))).toBe(dave.idFp);
  });

  it("ex_member_with_full_old_keyring_cannot_open_a_blob_sealed_after_the_rotation", async () => {
    // The ex-member holds everything of epoch 0 (private key and, here, a wsk) and the epoch-0 wrap form.
    const exOld = await deriveWorkspaceDataKeyV2({ priv: priv0, wsk: wsk0 }, WS, kid0);
    const exGen1 = await deriveWorkspaceDataKey(priv0, WS, kid0);
    const current = await deriveWorkspaceDataKeyV2({ priv: priv1, wsk: wsk1 }, WS, kid1);
    const ctx: BlobContext = { scope: `ws:${WS}`, kid: kid1, epoch: 1, purpose: "field", coll: "notes", rec: "r1", field: "body", ver: 3 };
    const blob = await encryptBlob("after the rotation", current, ctx);
    expect((await decryptBlob(blob, { dataKey: current }, ctx)).plaintext).toBe("after the rotation");
    for (const key of [exOld, exGen1, { ...exOld, kid: kid1 }]) {
      await expect(decryptBlob(blob, { dataKey: key }, ctx)).rejects.toThrow();
    }
    // Their own old blobs stay readable (the rotation is not retroactive).
    const oldCtx: BlobContext = { ...ctx, kid: kid0, epoch: 0 };
    const old = await encryptBlob("before", exOld, oldCtx);
    expect((await decryptBlob(old, { dataKey: exOld }, oldCtx)).plaintext).toBe("before");
  });
});

// ── Identity statements after a leaked-phrase re-key ──────────────

describe("identity statement leakedPredecessor", () => {
  let oldId: IdentityKey;
  let newId: IdentityKey;
  const KID = kidOf("enc-key");
  const base = (id: IdentityKey) => ({
    v: "idstmt1" as const, seq: 0, prev: null, userId: id.userId, idPub: id.idPub, encKid: KID,
    homes: [] as string[], at: "2026-12-06T00:00:00.000Z",
  });

  beforeAll(async () => {
    [oldId, newId] = await Promise.all([identityFor("u_alice", 11), identityFor("u_alice", 12)]);
  });

  it("stmt0 may name the replaced identity; the verified chain reports it, and a chain without it reports null", async () => {
    const stmt = await createIdStatement(newId, { prev: null, encKid: KID, homes: [], leakedPredecessor: oldId.idFp });
    expect(stmt.leakedPredecessor).toBe(oldId.idFp);
    const r = await verifyIdentity([stmt], { identity: newId, encKid: KID, provider });
    expect(r.state === "verified" && r.leakedPredecessor).toBe(oldId.idFp);
    expect(r.state === "verified" && r.succeededFrom).toBeNull();
    const plain = await createIdStatement(newId, { prev: null, encKid: KID, homes: [] });
    expect("leakedPredecessor" in plain).toBe(false);
    const p = await verifyIdentity([plain], { identity: newId, encKid: KID, provider });
    expect(p.state === "verified" && p.leakedPredecessor).toBeNull();
  });

  it("is signed: editing or adding it breaks the signature", async () => {
    const stmt = await createIdStatement(newId, { prev: null, encKid: KID, homes: [], leakedPredecessor: oldId.idFp });
    const edited = { ...stmt, leakedPredecessor: newId.idFp };
    await expect(verifyIdentity([edited], { identity: newId, encKid: KID, provider })).rejects.toMatchObject({ code: "bad_signature" });
    const plain = await createIdStatement(newId, { prev: null, encKid: KID, homes: [] });
    await expect(
      verifyIdentity([{ ...plain, leakedPredecessor: oldId.idFp }], { identity: newId, encKid: KID, provider }),
    ).rejects.toMatchObject({ code: "bad_signature" });
  });

  it("never with a succession, never naming itself, never started mid-chain", async () => {
    const s0 = await createIdStatement(newId, { prev: null, encKid: KID, homes: [] });
    await expect(
      createIdStatement(newId, { prev: s0, encKid: KID, homes: [], leakedPredecessor: oldId.idFp }),
    ).rejects.toMatchObject({ code: "malformed" });
    await expect(
      createIdStatement(newId, { prev: null, encKid: KID, homes: [], leakedPredecessor: newId.idFp }),
    ).rejects.toMatchObject({ code: "malformed" });
    const succession = await signSuccession(oldId, newId.idPub);
    await expect(
      createIdStatement(newId, { prev: null, encKid: KID, homes: [], succession, leakedPredecessor: oldId.idFp }),
    ).rejects.toMatchObject({ code: "malformed" });
    // A stored chain that starts naming it at seq 1 is not well-formed either.
    const forged = { ...base(newId), seq: 1, prev: await idStatementHash(s0), leakedPredecessor: oldId.idFp };
    const sig = toBase64Url(await newId.sign(enc(jcs({ ...forged, sig: null }))));
    await expect(
      verifyIdentity([s0, { ...forged, sig }], { identity: newId, encKid: KID, provider }),
    ).rejects.toMatchObject({ code: "malformed" });
  });

  it("leakedPredecessor persists: every statement of the chain repeats it, and dropping or changing it is refused", async () => {
    const s0 = await createIdStatement(newId, { prev: null, encKid: KID, homes: [], leakedPredecessor: oldId.idFp });
    const s1 = await createIdStatement(newId, { prev: s0, encKid: KID, homes: [] }); // inherited
    expect(s1.leakedPredecessor).toBe(oldId.idFp);
    const ok = await verifyIdentity([s0, s1], { identity: newId, encKid: KID, provider });
    expect(ok.state === "verified" && ok.leakedPredecessor).toBe(oldId.idFp);
    // A writer cannot change it mid-chain.
    await expect(
      createIdStatement(newId, { prev: s0, encKid: KID, homes: [], leakedPredecessor: newId.idFp }),
    ).rejects.toMatchObject({ code: "malformed" });
    // A stored statement that drops it, or names another, is refused.
    const dropped = { ...base(newId), seq: 1, prev: await idStatementHash(s0) };
    const other = { ...dropped, leakedPredecessor: kidOf("x").padEnd(43, "A") };
    for (const body of [dropped, other]) {
      const sig = toBase64Url(await newId.sign(enc(jcs({ ...body, sig: null }))));
      await expect(
        verifyIdentity([s0, { ...body, sig }], { identity: newId, encKid: KID, provider }),
      ).rejects.toMatchObject({ code: "malformed" });
    }
    // Absent on both is still valid.
    const p0 = await createIdStatement(newId, { prev: null, encKid: KID, homes: [] });
    const p1 = await createIdStatement(newId, { prev: p0, encKid: KID, homes: [] });
    const plain = await verifyIdentity([p0, p1], { identity: newId, encKid: KID, provider });
    expect(plain.state === "verified" && plain.leakedPredecessor).toBeNull();
    // The head a co-member sees carries it.
    const r = await verifyMemberStatement(s1, { userId: "u_alice", encKid: KID, provider });
    expect(r.leakedPredecessor).toBe(oldId.idFp);
  });

  it("a member's statement carrying it is reported but never counts as a succession", async () => {
    const stmt = await createIdStatement(newId, { prev: null, encKid: KID, homes: [], leakedPredecessor: oldId.idFp });
    const r = await verifyMemberStatement(stmt, {
      userId: "u_alice", encKid: KID, provider, pinned: { idFp: oldId.idFp, stmtSeq: 0 },
    });
    expect(r.change).toBe("changed");
    expect(r.leakedPredecessor).toBe(oldId.idFp);
    const none = await verifyMemberStatement(await createIdStatement(newId, { prev: null, encKid: KID, homes: [] }), {
      userId: "u_alice", encKid: KID, provider,
    });
    expect(none.leakedPredecessor).toBeNull();
  });
});

// ── Second review round ───────────────────────────────────────────

describe("workspace key rotation: second review round", () => {
  let alice: IdentityKey;
  let alice1: IdentityKey;
  let bob: IdentityKey;
  let carol: IdentityKey;
  let dave: IdentityKey;
  let mallory: IdentityKey;
  let X: IdentityKey;
  let U: Record<string, string>;
  const K0 = kidOf("ws-key-0");
  const K1 = kidOf("ws-key-1");
  const K2 = kidOf("ws-key-2");
  const K3 = kidOf("ws-key-3");
  const KA = kidOf("enc-alice");
  const KA2 = kidOf("enc-alice-2");
  const KB = kidOf("enc-bob");
  const KC = kidOf("enc-carol");
  const KD = kidOf("enc-dave");
  const KX = kidOf("enc-attacker");
  let C0: string;
  let C1: string;
  let C2: string;
  let C3: string;

  beforeAll(async () => {
    [alice, alice1, bob, carol, dave, mallory, X] = await Promise.all([
      identityFor("u_alice", 11), identityFor("u_alice", 12), identityFor("u_bob", 21), identityFor("u_carol", 31),
      identityFor("u_dave", 51), identityFor("u_mallory", 41), identityFor("u_x", 61),
    ]);
    U = {};
    for (const u of ["u_alice", "u_bob", "u_carol", "u_dave", "u_mallory", "u_x", "u_ghost"]) U[u] = await urefOf(u);
    [C0, C1, C2, C3] = await Promise.all(
      [K0, K1, K2, K3].map((k, n) => wskCommit(WS, k, new Uint8Array(32).fill(n + 1))),
    ) as [string, string, string, string];
  });

  const rec = async (userId: string, id: IdentityKey | null, encKid: string, n: number): Promise<WsLogMemberRecord> => ({
    uref: U[userId]!, idFp: id ? id.idFp : null, encKid, wrapHash: await wh(n),
  });
  async function push(log: WsLogEntry[], by: IdentityKey, type: CreateWsLogEntryInput["type"], extra: Partial<CreateWsLogEntryInput> = {}): Promise<WsLogEntry[]> {
    return [...log, await createWsLogEntry(by, { wsId: WS, log, signerUref: U[by.userId]!, type, ...extra })];
  }
  const opts = (extra: Partial<VerifyWsLogOptions> = {}): VerifyWsLogOptions => ({ wsId: WS, provider, urefs: U, allowRotate: true, ...extra });
  async function rotate(
    log: WsLogEntry[], by: IdentityKey,
    o: { epoch?: number; kid?: string; commit?: string; wraps: Array<[string, IdentityKey | null, string]>; heldBack?: string[]; removed?: string[]; keyring?: number[] },
  ): Promise<WsLogEntry[]> {
    const epoch = o.epoch ?? 1;
    return push(log, by, "rotate", {
      epoch, wsPubKid: o.kid ?? K1, wskCommit: o.commit ?? C1,
      wraps: await Promise.all(o.wraps.map(([u, id, k], n) => rec(u, id, k, 50 + n))),
      heldBack: (o.heldBack ?? []).map((u) => U[u]!), removed: (o.removed ?? []).map((u) => U[u]!),
      keyringEpochs: o.keyring ?? [epoch - 1],
    });
  }
  async function team(): Promise<WsLogEntry[]> {
    let log = await push([], alice, "genesis", { epoch: 0, wsPubKid: K0, wskCommit: C0, member: await rec("u_alice", alice, KA, 1) });
    log = await push(log, alice, "add", { member: await rec("u_bob", bob, KB, 2) });
    log = await push(log, alice, "add", { member: await rec("u_carol", carol, KC, 3) });
    return log;
  }
  const leakedFrom = () => ({ [alice1.idFp]: alice.idFp });
  const histAccepted = (fromSeq: number) => ({ u_alice: [{ idFp: alice.idFp, fromSeq: 0 }, { idFp: alice1.idFp, fromSeq }] });
  const pendingHist = () => ({ u_alice: [{ idFp: alice.idFp, fromSeq: 0 }] });
  const code = async (p: Promise<unknown>): Promise<string> =>
    p.then(() => "OK", (e: unknown) => (e instanceof WsLogError ? e.code : `other:${String(e)}`));

  it("pins are applied-head pins: one that points into the pending zone, or that a withheld uref answer re-opens, is log_rollback", async () => {
    let log = await team();
    log = await rotate(log, alice1, { wraps: [["u_alice", alice1, KA2], ["u_bob", bob, KB], ["u_carol", carol, KC]] });
    const accepted = verified(await verifyWsLog(log, opts({ idHist: histAccepted(3), leakedFrom: leakedFrom() })));
    expect(accepted.head.seq).toBe(3);
    // A hostile server hides the userId→uref answer: the same log is now pending and the applied head regresses.
    await expectWsError(
      verifyWsLog(log, opts({ idHist: histAccepted(3), leakedFrom: leakedFrom(), urefs: null, pin: accepted.head })),
      "log_rollback",
    );
    // A pin naming an entry that is served but not applied.
    const withBob = await push(log, bob, "v2only");
    const pin = { seq: 3, headHash: await wsLogEntryHash(withBob[3]!) };
    await expectWsError(verifyWsLog(withBob, opts({ leakedFrom: leakedFrom(), idHist: pendingHist(), pin })), "log_rollback");
    // Control: a pin at the applied head, with the identity pending, is fine.
    const ok = verified(await verifyWsLog(withBob, opts({
      leakedFrom: leakedFrom(), idHist: pendingHist(), pin: { seq: 2, headHash: await wsLogEntryHash(withBob[2]!) },
    })));
    expect(ok.head.seq).toBe(2);
  });

  it("a violation hidden behind a pending rotate is refused now, not after the user accepts the identity", async () => {
    let log = await team();
    log = await rotate(log, alice1, { wraps: [["u_alice", alice1, KA2], ["u_bob", bob, KB]], heldBack: ["u_carol"] });
    // carol, held back by the pending rotate, signs an add of an attacker in the pending zone.
    const bad = await push(log, carol, "add", { member: await rec("u_x", X, KX, 8) });
    const o = opts({ leakedFrom: leakedFrom(), idHist: pendingHist() });
    await expectWsError(verifyWsLog(bad, o), "signer_not_keyholder");
    // Same log, accepted by the device: the same refusal (the prompt would have led here).
    await expectWsError(verifyWsLog(bad, opts({ leakedFrom: leakedFrom(), idHist: histAccepted(3) })), "signer_not_keyholder");
    // Control: without that entry the user is asked.
    expect(verified(await verifyWsLog(log, o)).pending).not.toBeNull();
    // A held member's own rotate in the pending zone is a counter-rotation and stays valid after the accept.
    const counter = await rotate(log, carol, {
      epoch: 2, kid: K2, commit: C2, keyring: [0], wraps: [["u_carol", carol, KC]], heldBack: ["u_alice", "u_bob"],
    });
    expect(verified(await verifyWsLog(counter, o)).pending).not.toBeNull();
    // Entries after the pending rotate are judged by their content too, not only their signer.
    const nonsense = await push(log, bob, "remove", { uref: U["u_x"]! });
    await expectWsError(verifyWsLog(nonsense, o), "bad_remove");
    expect(verified(await verifyWsLog(await push(log, bob, "remove", { uref: U["u_carol"]! }), o)).pending).not.toBeNull();
  });

  it("a kp-less bind is a claim in every verifier: keyful and keyless reach the same result, with or without a rotate that restates it", async () => {
    const m0 = await macKey(K0, 7);
    const m1 = await macKey(K1, 8);
    let log = await push([], alice, "genesis", { epoch: 0, wsPubKid: K0, wskCommit: C0, member: await rec("u_alice", alice, KA, 1) });
    log = await push(log, alice, "add", { member: await rec("u_dave", null, KD, 2) });
    log = await push(log, alice, "bind", { member: await rec("u_dave", dave, KD, 2) }); // no mac: no kp
    expect(log[2]!.kp).toBeUndefined();
    const keyful = opts({ macV2: [m0, m1] });
    const keyless = opts({ macV2: [m1] });
    // The honest rotate restates dave as unbound.
    const honest = await rotate(log, alice, { wraps: [["u_alice", alice, KA], ["u_dave", null, KD]] });
    expect(await code(verifyWsLog(honest, keyful))).toBe("OK");
    expect(await code(verifyWsLog(honest, keyless))).toBe("OK");
    const dv = (v: WsLogVerification) => verified(v).members.find((m) => m.userId === "u_dave")!;
    expect(dv(await verifyWsLog(honest, keyless))).toMatchObject({ idFp: null, claimedIdFp: null });
    // M restates the claimed attacker identity: refused alike.
    let forged = await push([], alice, "genesis", { epoch: 0, wsPubKid: K0, wskCommit: C0, member: await rec("u_alice", alice, KA, 1) });
    forged = await push(forged, alice, "add", { member: await rec("u_dave", null, KD, 2) });
    forged = await push(forged, alice, "bind", { member: await rec("u_dave", X, KD, 2) });
    const restated = await rotate(forged, alice, { wraps: [["u_alice", alice, KA], ["u_dave", X, KD]] });
    expect(await code(verifyWsLog(restated, keyful))).toBe("bad_rotate");
    expect(await code(verifyWsLog(restated, keyless))).toBe("bad_rotate");
    // And X cannot sign as dave on either (the same code on both, not bind_unverifiable on one).
    const asDave = await createWsLogEntry(X, { wsId: WS, log: forged, signerUref: U["u_dave"]!, type: "add", member: await rec("u_carol", carol, KC, 9) });
    expect(await code(verifyWsLog([...forged, asDave], keyful))).toBe("signer_not_keyholder");
    expect(await code(verifyWsLog([...forged, asDave], keyless))).toBe("signer_not_keyholder");
    // Control: a bind that carries a kp this verifier merely cannot check is recorded unproven, not refused.
    let withKp = await push([], alice, "genesis", { epoch: 0, wsPubKid: K0, wskCommit: C0, member: await rec("u_alice", alice, KA, 1) });
    withKp = await push(withKp, alice, "add", { member: await rec("u_dave", null, KD, 2) });
    withKp = await push(withKp, alice, "bind", { member: await rec("u_dave", dave, KD, 2), mac: m0 });
    withKp = await rotate(withKp, alice, { wraps: [["u_alice", alice, KA], ["u_dave", dave, KD]] });
    expect(dv(await verifyWsLog(withKp, keyless))).toMatchObject({ idFp: dave.idFp, idFpProven: false });
    expect(dv(await verifyWsLog(withKp, keyful))).toMatchObject({ idFp: dave.idFp, idFpProven: true });
  });

  it("a rotate or rewrap never changes another member's encryption key; the signer's own new key is allowed", async () => {
    const t = await team();
    const swapped = await rotate(t, alice, { wraps: [["u_alice", alice, KA], ["u_bob", bob, KX], ["u_carol", carol, KC]] });
    await expectWsError(verifyWsLog(swapped, opts()), "bad_rotate");
    const rewrapSwapped = await push(t, alice, "rewrap", {
      wskCommit: C0, keyringEpochs: [], heldBack: [],
      wraps: [await rec("u_alice", alice, KA, 60), await rec("u_bob", bob, KX, 61), await rec("u_carol", carol, KC, 62)],
    });
    await expectWsError(verifyWsLog(rewrapSwapped, opts()), "bad_rewrap");
    // Control: the signer may carry its own new key, and unchanged keys pass.
    const own = await rotate(t, alice, { wraps: [["u_alice", alice, KA2], ["u_bob", bob, KB], ["u_carol", carol, KC]] });
    expect(verified(await verifyWsLog(own, opts())).members.find((m) => m.userId === "u_alice")!.encKid).toBe(KA2);
    // A counter-rotation by a held member cannot slip a key in for anyone else either.
    const garbage = await rotate(t, carol, { wraps: [["u_carol", carol, KC]], heldBack: ["u_alice", "u_bob"] });
    const counter = await rotate(garbage, alice, {
      epoch: 2, kid: K2, commit: C2, keyring: [0], wraps: [["u_alice", alice, KA]], heldBack: ["u_bob"], removed: ["u_carol"],
    });
    verified(await verifyWsLog(counter, opts()));
  });

  it("succession_cannot_take_another_holders_identity: idfp_reused in a leaked-phrase rotate", async () => {
    // bob is (mis)bound to the identity alice's replacement will use.
    let log = await push([], alice, "genesis", { epoch: 0, wsPubKid: K0, wskCommit: C0, member: await rec("u_alice", alice, KA, 1) });
    log = await push(log, alice, "add", { member: await rec("u_bob", alice1, KB, 2) });
    log = await rotate(log, alice1, { wraps: [["u_alice", alice1, KA2], ["u_bob", alice1, KB]] });
    await expectWsError(
      verifyWsLog(log, opts({ leakedFrom: leakedFrom(), idHist: histAccepted(2) })),
      "idfp_reused",
    );
    // Control: with an unrelated bob the same shape is a normal pending rotate.
    let ok = await push([], alice, "genesis", { epoch: 0, wsPubKid: K0, wskCommit: C0, member: await rec("u_alice", alice, KA, 1) });
    ok = await push(ok, alice, "add", { member: await rec("u_bob", bob, KB, 2) });
    ok = await rotate(ok, alice1, { wraps: [["u_alice", alice1, KA2], ["u_bob", bob, KB]] });
    expect(verified(await verifyWsLog(ok, opts({ leakedFrom: leakedFrom(), idHist: pendingHist() }))).pending).not.toBeNull();
  });

  it("a held-back member signing anything but a rotate in the pending zone is refused", async () => {
    // alice's rotate holds carol back (applied), then a pending rotate by alice's new identity.
    let log = await team();
    log = await rotate(log, alice, { wraps: [["u_alice", alice, KA], ["u_bob", bob, KB]], heldBack: ["u_carol"] });
    log = await rotate(log, alice1, {
      epoch: 2, kid: K2, commit: C2, keyring: [1, 0], wraps: [["u_alice", alice1, KA2], ["u_bob", bob, KB]], heldBack: ["u_carol"],
    });
    const o = opts({ leakedFrom: leakedFrom(), idHist: pendingHist() });
    expect(verified(await verifyWsLog(log, o)).pending!.seq).toBe(4);
    for (const type of ["add", "remove"] as const) {
      const extra: Partial<CreateWsLogEntryInput> = type === "add" ? { member: await rec("u_x", X, KX, 8) } : { uref: U["u_bob"]! };
      await expectWsError(verifyWsLog(await push(log, carol, type, extra), o), "signer_not_keyholder");
    }
    // Her own rotate (a counter-rotation) is let through.
    const counter = await rotate(log, carol, {
      epoch: 3, kid: K3, commit: C3, keyring: [0], wraps: [["u_carol", carol, KC]], heldBack: ["u_alice", "u_bob"],
    });
    expect(verified(await verifyWsLog(counter, o)).pending).not.toBeNull();
  });

  // ── Planner ───────────────────────────────────────────────────

  const roster = (): RosterMember[] => [
    { uref: U["u_alice"]!, idFp: alice.idFp, encKid: KA, state: "pinned" },
    { uref: U["u_bob"]!, idFp: bob.idFp, encKid: KB, state: "pinned" },
  ];
  const self = () => ({ uref: U["u_alice"]!, idFp: alice.idFp, encKid: KA });

  it("a held-back keyholder plans a counter-rotation; a rewrap, a removed or an unknown self is refused", async () => {
    const t = await team();
    const garbage = await rotate(t, carol, { wraps: [["u_carol", carol, KC]], heldBack: ["u_alice", "u_bob"] });
    const lv = await verifyWsLog(garbage, opts());
    expect(verified(lv).members.find((m) => m.userId === "u_alice")!.held).toBe(true);
    const base: PlanInput = { mode: "ordinary", log: lv, self: self(), roster: roster(), confirmedAbsent: new Set([U["u_carol"]!]) };
    const r = planRotation(base);
    if (!r.ok) throw new Error(JSON.stringify(r.refusal));
    expect(r.plan.wraps.map((w) => w.uref)).toEqual([U["u_alice"]]);
    expect(r.plan.heldBack).toEqual([{ uref: U["u_bob"], reason: "held_before" }]);
    expect(r.plan.entryRemoved).toEqual([U["u_carol"]]);
    // The plan is a counter-rotation the verifier accepts.
    const entry = await createWsLogEntry(alice, {
      wsId: WS, log: garbage, type: "rotate", signerUref: U["u_alice"]!, epoch: 2, wsPubKid: K2, wskCommit: C2,
      wraps: await Promise.all(r.plan.wraps.map(async (w, n) => ({ ...w, wrapHash: await wh(90 + n) }))),
      heldBack: r.plan.heldBack.map((h) => h.uref), removed: r.plan.entryRemoved, keyringEpochs: [0],
    });
    expect(verified(await verifyWsLog([...garbage, entry], opts())).epoch).toBe(2);
    // Other kinds and other selfs.
    expect(planRewrap(base)).toEqual({ ok: false, refusal: { code: "signer_not_keyholder" } });
    expect(planRotation({ ...base, self: { uref: U["u_x"]!, idFp: X.idFp, encKid: KX } })).toEqual({
      ok: false, refusal: { code: "signer_not_keyholder" },
    });
    const removed = await verifyWsLog(await push(t, alice, "remove", { uref: U["u_carol"]! }), opts());
    expect(planRotation({ ...base, log: removed, self: { uref: U["u_carol"]!, idFp: carol.idFp, encKid: KC } })).toEqual({
      ok: false, refusal: { code: "signer_not_keyholder" },
    });
  });

  it("plan fields: a rewrap has no entryRemoved, and commitRemoved never names a logged member", async () => {
    const t = await team();
    const removedLog = await verifyWsLog(await push(t, alice, "remove", { uref: U["u_carol"]! }), opts());
    const input: PlanInput = {
      mode: "ordinary", log: removedLog, self: self(), roster: roster(),
      wrapIndex: [U["u_alice"]!, U["u_bob"]!, U["u_carol"]!, U["u_ghost"]!],
    };
    const rot = planRotation(input);
    const rew = planRewrap(input);
    if (!rot.ok || !rew.ok) throw new Error("refused");
    // The removed member is for the signed entry in a rotate only.
    expect(rot.plan.entryRemoved).toEqual([U["u_carol"]]);
    expect(rew.plan.entryRemoved).toEqual([]);
    // The ghost is for the commit; the logged member (removed, off the roster, still in the index) is not.
    expect(rot.plan.commitRemoved).toEqual([U["u_ghost"]]);
    expect(rew.plan.commitRemoved).toEqual([U["u_ghost"]]);
  });

  it("vouchedUrefs: an honest rotate that merely restates a leaked-key-inserted member does not vouch for it", async () => {
    let log = await push([], alice, "genesis", { epoch: 0, wsPubKid: K0, wskCommit: C0, member: await rec("u_alice", alice, KA, 1) });
    log = await push(log, alice, "add", { member: await rec("u_bob", bob, KB, 2) });
    log = await push(log, alice, "add", { member: await rec("u_mallory", mallory, KD, 3) }); // inserted with the leaked key
    const args = { leakedIdFp: alice.idFp, pinned: new Set([U["u_bob"]!]), self: U["u_alice"]! };
    const before = await vouchedUrefs(log, verified(await verifyWsLog(log, opts())), args);
    expect(before.has(U["u_mallory"]!)).toBe(false);
    log = await rotate(log, bob, { wraps: [["u_alice", alice, KA], ["u_bob", bob, KB], ["u_mallory", mallory, KD]] });
    const after = await vouchedUrefs(log, verified(await verifyWsLog(log, opts())), args);
    expect(after.has(U["u_mallory"]!)).toBe(false);
    // A migrated listing does introduce its members.
    const mig = await push([], bob, "migrated", {
      epoch: 0, wsPubKid: K0, wrapIndexDigest: C0, basis: "pinned",
      wraps: [await rec("u_bob", bob, KB, 2), await rec("u_carol", carol, KC, 3)],
    });
    const m = await vouchedUrefs(mig, verified(await verifyWsLog(mig, opts())), { ...args, pinned: new Set() });
    expect(m.has(U["u_carol"]!)).toBe(false); // bob is not yet vouched here: not a root
    const m2 = await vouchedUrefs(mig, verified(await verifyWsLog(mig, opts())), args);
    expect(m2.has(U["u_carol"]!)).toBe(true);
  });
});
