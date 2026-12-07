import { describe, it, expect, beforeAll } from "vitest";
import {
  generateKeypair,
  computeKidForKey,
  exportPrivateKeyPkcs8,
  deriveWorkspaceMacKey,
} from "../src/vault/index.js";
import type { WorkspaceMacKey } from "../src/vault/index.js";
import {
  bindProof,
  deriveIdentityKey,
  createIdStatement,
  signSuccession,
  verifyMemberStatement,
  homeCommitment,
  idStatementHash,
  IdentityKeyError,
  webCryptoEd25519,
  jcs,
  verifyWsLog,
  createWsLogEntry,
  wsLogEntryHash,
  userRef,
  wrapHash,
  safetyNumber,
  WsLogError,
} from "../src/identity/index.js";
import type {
  IdentityKey,
  WsLogEntry,
  CreateWsLogEntryInput,
  VerifyWsLogOptions,
  WsLogVerification,
} from "../src/identity/index.js";
import { toBase64Url } from "../src/vault/encoding.js";

const provider = webCryptoEd25519;
const enc = (s: string): Uint8Array => new TextEncoder().encode(s);
/** A canonical 22-char kid (16 bytes) derived from a label. */
const kidOf = (s: string): string => {
  const b = new Uint8Array(16);
  b.set(enc(s).slice(0, 16));
  return toBase64Url(b);
};

/** What the tests give id's role: a per-user secret, and urefs derived from it per workspace. */
const USERS = ["u_alice", "u_bob", "u_carol", "u_srv"];
const WSIDS = ["ws_team", "ws_a", "ws_b", "ws_A", "ws_B", "ws_home", "ws_x", "ws_other"];
const userKey = (userId: string): Uint8Array =>
  new Uint8Array(32).fill(([...userId].reduce((a, c) => a + c.charCodeAt(0), 0) % 250) + 1);
const urefOf = (userId: string, wsId: string): Promise<string> => userRef(userKey(userId), wsId);
const urefMaps: Record<string, Record<string, string>> = {};

interface MemberIn {
  userId: string;
  idFp: string | null;
  encKid: string;
  wrapHash: string;
}
type MkInput = Omit<CreateWsLogEntryInput, "member" | "wraps" | "signerUref"> & {
  member?: MemberIn;
  wraps?: MemberIn[];
};
/** createWsLogEntry with userIds turned into the urefs id would have issued. */
async function mk(by: IdentityKey, input: MkInput): Promise<WsLogEntry> {
  const rec = async (m: MemberIn) => ({
    uref: await urefOf(m.userId, input.wsId),
    idFp: m.idFp,
    encKid: m.encKid,
    wrapHash: m.wrapHash,
  });
  const { member, wraps, ...rest } = input;
  return createWsLogEntry(by, {
    ...rest,
    signerUref: await urefOf(by.userId, input.wsId),
    ...(member ? { member: await rec(member) } : {}),
    ...(wraps ? { wraps: await Promise.all(wraps.map(rec)) } : {}),
  });
}

async function identityFor(userId: string, seedByte: number): Promise<IdentityKey> {
  const k = await crypto.subtle.importKey(
    "raw",
    new Uint8Array(32).fill(seedByte),
    { name: "AES-GCM", length: 256 },
    true,
    ["wrapKey", "unwrapKey"],
  );
  return deriveIdentityKey(k, userId, provider);
}

async function expectWsError(p: Promise<unknown>, code: string): Promise<WsLogError> {
  const err = await p.then(
    () => null,
    (e: unknown) => e,
  );
  expect(err).toBeInstanceOf(WsLogError);
  expect((err as WsLogError).code).toBe(code);
  return err as WsLogError;
}

async function expectIdError(p: Promise<unknown>, code: string): Promise<void> {
  const err = await p.then(
    () => null,
    (e: unknown) => e,
  );
  expect(err).toBeInstanceOf(IdentityKeyError);
  expect((err as IdentityKeyError).code).toBe(code);
}

/** Sign any entry body as `id`, bypassing createWsLogEntry's checks. */
async function forge(id: IdentityKey, body: Omit<WsLogEntry, "sig">): Promise<WsLogEntry> {
  const sig = await id.sign(enc(jcs({ ...body, sig: null })));
  return { ...body, sig: toBase64Url(sig) };
}

describe("workspace key log", () => {
  let alice: IdentityKey;
  let bob: IdentityKey;
  let bobNew: IdentityKey;
  let carol: IdentityKey;
  let srv: IdentityKey;
  let wsKid: string;
  let wsMac: (wsId: string) => Promise<WorkspaceMacKey>;
  let srvKid: string;
  let srvMac: (wsId: string) => Promise<WorkspaceMacKey>;
  const wh = (n: number): Promise<string> => wrapHash(new Uint8Array([n, 1, 2, 3]));
  const KA = kidOf("kid-alice");
  const KB = kidOf("kid-bob");
  const KC = kidOf("kid-carol");
  const KS = kidOf("kid-srv");

  beforeAll(async () => {
    [alice, bob, bobNew, carol, srv] = await Promise.all([
      identityFor("u_alice", 1),
      identityFor("u_bob", 2),
      identityFor("u_bob", 3),
      identityFor("u_carol", 4),
      identityFor("u_srv", 5),
    ]);
    const [real, fake] = await Promise.all([generateKeypair(), generateKeypair()]);
    wsKid = await computeKidForKey(real.publicKey);
    srvKid = await computeKidForKey(fake.publicKey);
    const realP8 = await exportPrivateKeyPkcs8(real.privateKey);
    const fakeP8 = await exportPrivateKeyPkcs8(fake.privateKey);
    wsMac = (wsId) => deriveWorkspaceMacKey(realP8, wsId, wsKid);
    srvMac = (wsId) => deriveWorkspaceMacKey(fakeP8, wsId, srvKid);
    for (const w of WSIDS) {
      urefMaps[w] = {};
      for (const u of USERS) urefMaps[w]![u] = await urefOf(u, w);
    }
  }, 60_000);

  const member = async (
    id: IdentityKey | null,
    userId: string,
    encKid: string,
    n: number,
  ): Promise<MemberIn> => ({
    userId,
    idFp: id ? id.idFp : null,
    encKid,
    wrapHash: await wh(n),
  });

  async function genesis(wsId: string, by: IdentityKey, encKid: string): Promise<WsLogEntry[]> {
    return [
      await mk(by, {
        wsId, log: [], type: "genesis", epoch: 1, wsPubKid: wsKid,
        member: await member(by, by.userId, encKid, 1),
      }),
    ];
  }
  async function append(
    wsId: string,
    log: WsLogEntry[],
    by: IdentityKey,
    rest: Partial<Parameters<typeof createWsLogEntry>[1]> & { type: "add" | "bind" | "v2only" },
  ): Promise<WsLogEntry[]> {
    return [...log, await mk(by, { wsId, log, ...rest })];
  }
  const opts = (wsId: string, extra: Partial<VerifyWsLogOptions> = {}): VerifyWsLogOptions => ({
    wsId,
    provider,
    urefs: urefMaps[wsId] ?? null,
    ...extra,
  });
  const verified = (v: WsLogVerification) => {
    if (v.state !== "verified") throw new Error("expected a verified log");
    return v;
  };

  // ── Happy path ──────────────────────────────────────────────────

  it("genesis, add, bind (kp), v2only: verifies and reports members", async () => {
    const wsId = "ws_team";
    const mac = await wsMac(wsId);
    let log = await genesis(wsId, alice, KA);
    log = await append(wsId, log, alice, { type: "add", member: await member(null, "u_bob", KB, 2) });
    log = await append(wsId, log, alice, {
      type: "bind", member: await member(bob, "u_bob", KB, 2), mac,
    });
    log = await append(wsId, log, alice, { type: "v2only" });
    const v = verified(await verifyWsLog(log, opts(wsId, { mac })));
    expect(v.head.seq).toBe(3);
    expect(v.head.headHash).toBe(await wsLogEntryHash(log[3]!));
    expect(v.v2only).toBe(true);
    expect(v.isHome).toBe(false);
    expect(v.wsPubKid).toBe(wsKid);
    const bobM = v.members.find((m) => m.userId === "u_bob")!;
    expect(bobM.idFp).toBe(bob.idFp);
    expect(bobM.status).toBe("first_contact");
    expect(v.members.find((m) => m.userId === "u_alice")!.status).toBe("first_contact");
  });

  it("status is pinned when this device's history already trusts the idFp", async () => {
    const wsId = "ws_team";
    const log = await genesis(wsId, alice, KA);
    const v = verified(
      await verifyWsLog(log, opts(wsId, { idHist: { u_alice: [{ idFp: alice.idFp, fromSeq: 0 }] } })),
    );
    expect(v.members[0]!.status).toBe("pinned");
  });

  it("uref: per workspace, stable for one, and nothing in the log can recompute it from a userId", async () => {
    const a = await genesis("ws_a", alice, KA);
    const b = await genesis("ws_b", alice, KA);
    const again = await genesis("ws_a", alice, KA);
    expect(a[0]!.signer.uref).not.toBe(b[0]!.signer.uref);
    expect(a[0]!.signer.uref).toBe(again[0]!.signer.uref);
    expect(a[0]!.signer.uref).toBe(await urefOf("u_alice", "ws_a"));
    // Without the per-user key the userId is no use: no salt, no userId anywhere in the entry.
    const text = JSON.stringify(a);
    expect(text).not.toContain("u_alice");
    expect(text).not.toContain("salt");
    // Another user key gives another uref: the key is the whole secret.
    expect(await userRef(new Uint8Array(32).fill(9), "ws_a")).not.toBe(a[0]!.signer.uref);
    await expect(userRef(new Uint8Array(16), "ws_a")).rejects.toThrow();
  });

  it("the entry schema is strict: no email, no salt, no userId field is accepted", async () => {
    const wsId = "ws_team";
    const log = await genesis(wsId, alice, KA);
    for (const extra of [{ email: "a@example.com" }, { salt: "A".repeat(43) }, { userId: "u_alice" }]) {
      await expectWsError(verifyWsLog([{ ...log[0]!, ...extra }], opts(wsId)), "malformed");
    }
    await expectWsError(
      verifyWsLog([{ ...log[0]!, member: { ...log[0]!.member!, email: "a@example.com" } }], opts(wsId)),
      "malformed",
    );
    await expectWsError(
      verifyWsLog([{ ...log[0]!, signer: { ...log[0]!.signer, userId: "u_alice" } }], opts(wsId)),
      "malformed",
    );
  });

  it("a lying uref→userId answer is caught through the idFp this device already trusts", async () => {
    const wsId = "ws_team";
    let log = await genesis(wsId, alice, KA);
    log = await append(wsId, log, alice, { type: "add", member: await member(carol, "u_carol", KC, 3) });
    const lie = { ...urefMaps[wsId]!, u_bob: urefMaps[wsId]!.u_carol! };
    delete (lie as Record<string, string>).u_carol;
    const err = await expectWsError(
      verifyWsLog(log, opts(wsId, { urefs: lie, idHist: { u_bob: [{ idFp: bob.idFp, fromSeq: 0 }] } })),
      "member_key_changed",
    );
    expect(err.detail.userId).toBe("u_bob");
    // The same answer for someone this device has no history for is only first contact.
    const v = verified(await verifyWsLog(log, opts(wsId, { urefs: lie })));
    expect(v.members.find((m) => m.userId === "u_bob")!.status).toBe("first_contact");
    // Two users sharing one uref is refused outright.
    await expectWsError(
      verifyWsLog(log, opts(wsId, { urefs: { u_alice: lie.u_bob!, u_bob: lie.u_bob! } })),
      "malformed",
    );
  });

  it("no log and no requirement for one is 'absent'", async () => {
    expect(await verifyWsLog(null, opts("ws_x"))).toEqual({ state: "absent" });
    expect(await verifyWsLog([], opts("ws_x"))).toEqual({ state: "absent" });
  });

  // ── Structure ───────────────────────────────────────────────────

  it("refuses: tampered entry, seq gap, broken prev, other workspace, unknown key, rotate, epoch change", async () => {
    const wsId = "ws_team";
    let log = await genesis(wsId, alice, KA);
    log = await append(wsId, log, alice, { type: "add", member: await member(null, "u_bob", KB, 2) });

    await expectWsError(
      verifyWsLog([log[0]!, { ...log[1]!, at: "2030-01-01T00:00:00Z" }], opts(wsId)),
      "bad_signature",
    );
    await expectWsError(verifyWsLog([log[1]!], opts(wsId)), "bad_genesis");
    await expectWsError(
      verifyWsLog([log[0]!, await forge(alice, { ...strip(log[1]!), seq: 2 })], opts(wsId)),
      "not_contiguous",
    );
    await expectWsError(
      verifyWsLog([log[0]!, await forge(alice, { ...strip(log[1]!), prev: log[0]!.prev ?? "A".repeat(43) })], opts(wsId)),
      "not_contiguous",
    );
    await expectWsError(verifyWsLog(log, opts("ws_other")), "wrong_workspace");
    await expectWsError(
      verifyWsLog([{ ...log[0]!, extra: 1 } as unknown as WsLogEntry], opts(wsId)),
      "malformed",
    );
    await expectWsError(
      verifyWsLog([log[0]!, { ...log[1]!, type: "rotate" }], opts(wsId)),
      "rotate_not_allowed",
    );
    await expectWsError(
      verifyWsLog([log[0]!, await forge(alice, { ...strip(log[1]!), epoch: 2 })], opts(wsId)),
      "epoch_changed",
    );
    await expectWsError(
      verifyWsLog([log[0]!, await forge(alice, { ...strip(log[1]!), wsPubKid: srvKid })], opts(wsId)),
      "epoch_changed",
    );
  });

  it("a signer must be a keyholder with a bound identity", async () => {
    const wsId = "ws_team";
    let log = await genesis(wsId, alice, KA);
    // Carol never joined.
    const stranger = await mk(carol, {
      wsId, log, type: "add", member: await member(null, "u_srv", KS, 9),
    });
    await expectWsError(verifyWsLog([...log, stranger], opts(wsId)), "signer_not_keyholder");
    // Bob joined as a v1 holder: no identity, so he cannot sign yet.
    log = await append(wsId, log, alice, { type: "add", member: await member(null, "u_bob", KB, 2) });
    const early = await mk(bob, {
      wsId, log, type: "add", member: await member(null, "u_carol", KC, 3),
    });
    await expectWsError(verifyWsLog([...log, early], opts(wsId)), "signer_not_keyholder");
  });

  it("a duplicate add is refused; a replaced wrap keeps the identity; any identity change through add is D8", async () => {
    const wsId = "ws_team";
    let log = await genesis(wsId, alice, KA);
    log = await append(wsId, log, alice, { type: "add", member: await member(bob, "u_bob", KB, 2) });
    const dup = await append(wsId, log, alice, { type: "add", member: await member(bob, "u_bob", KB, 2) });
    await expectWsError(verifyWsLog(dup, opts(wsId)), "duplicate_add");
    // Same identity, a new wrap under a new encKid: a regrant, no acceptance needed.
    const regrant = await append(wsId, log, alice, { type: "add", member: await member(bob, "u_bob", KC, 7) });
    const v = verified(await verifyWsLog(regrant, opts(wsId)));
    const bobM = v.members.find((m) => m.userId === "u_bob")!;
    expect(bobM.encKid).toBe(KC);
    expect(bobM.idFp).toBe(bob.idFp);
    // A different identity through add is D8, and is accepted per workspace like a bind.
    const swap = await append(wsId, log, alice, { type: "add", member: await member(bobNew, "u_bob", KB, 2) });
    const err = await expectWsError(verifyWsLog(swap, opts(wsId)), "member_key_changed");
    verified(
      await verifyWsLog(
        swap,
        opts(wsId, {
          idHist: { u_bob: [{ idFp: bob.idFp, fromSeq: 1 }, { idFp: bobNew.idFp, fromSeq: err.detail.seq! }] },
        }),
      ),
    );
    // Dropping an identity through add is always refused.
    const drop = await append(wsId, log, alice, { type: "add", member: await member(null, "u_bob", KB, 2) });
    await expectWsError(
      verifyWsLog(drop, opts(wsId, { idHist: { u_bob: [{ idFp: bob.idFp, fromSeq: 1 }] } })),
      "member_key_changed",
    );
  });

  it("bind_server_identity_on_wrap_holder_refused: the same attack through add over a v1 holder", async () => {
    const wsId = "ws_team";
    const log = await attackLog(wsId); // bob holds a v1 wrap (idFp null); srv is a keyholder
    const viaAdd = await append(wsId, log, srv, { type: "add", member: await member(srv, "u_bob", KB, 2) });
    const err = await expectWsError(verifyWsLog(viaAdd, opts(wsId)), "member_key_changed");
    expect(err.detail.userId).toBe("u_bob");
  });

  it("a verifier without the MAC key cannot judge a member who signed after an unproven bind: bind_unverifiable", async () => {
    const wsId = "ws_team";
    const mac = await wsMac(wsId);
    let log = await attackLog(wsId);
    log = await append(wsId, log, alice, { type: "bind", member: await member(bob, "u_bob", KB, 2), mac });
    log = await append(wsId, log, bob, { type: "add", member: await member(null, "u_carol", KC, 3) });
    // With the key: bob is bound and may sign.
    verified(await verifyWsLog(log, opts(wsId, { mac })));
    // Without it the verifier cannot tell, and says so instead of calling the log hostile.
    await expectWsError(verifyWsLog(log, opts(wsId)), "bind_unverifiable");
    // A bind that really carries no valid proof is still signer_not_keyholder for a verifier that could check.
    const bare = await append(wsId, await attackLog(wsId), alice, {
      type: "bind", member: await member(bob, "u_bob", KB, 2),
    });
    const forgedSig = [...bare, await mk(bob, { wsId, log: bare, type: "v2only" })];
    await expectWsError(verifyWsLog(forgedSig, opts(wsId, { mac })), "signer_not_keyholder");
  });

  it("another identity under your own uref is member_key_changed once id's urefs (or your own entries) name it", async () => {
    const wsId = "ws_team";
    let log = await genesis(wsId, alice, KA);
    // An insider keyholder adds bob's uref with their OWN identity.
    log = await append(wsId, log, alice, { type: "add", member: { ...(await member(carol, "u_bob", KB, 2)) } });
    const selfBob = { identity: bob, homes: [] };
    const err = await expectWsError(verifyWsLog(log, opts(wsId, { self: selfBob })), "member_key_changed");
    expect(err.detail.userId).toBe("u_bob");
    // Control: the same log is fine for someone whose own uref is not the one named.
    verified(await verifyWsLog(log, opts(wsId, { self: { identity: carol, homes: [] }, urefs: { u_carol: urefMaps[wsId]!.u_carol! } })));
  });

  it("non-canonical base64url is refused: a re-spelled sig cannot change an entry's hash", async () => {
    const wsId = "ws_team";
    const log = await genesis(wsId, alice, KA);
    const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    const sig = log[0]!.sig;
    const alt = sig.slice(0, -1) + alphabet[alphabet.indexOf(sig.at(-1)!) ^ 1];
    // The control: it decodes to the same 64 bytes.
    expect(Buffer.from(alt, "base64url").equals(Buffer.from(sig, "base64url"))).toBe(true);
    await expectWsError(verifyWsLog([{ ...log[0]!, sig: alt }], opts(wsId)), "malformed");
    // Same for a statement.
    const stmt = await createIdStatement(bob, { prev: null, encKid: KB, homes: [] });
    const stmtAlt = { ...stmt, sig: stmt.sig.slice(0, -1) + alphabet[alphabet.indexOf(stmt.sig.at(-1)!) ^ 1] };
    await expectIdError(verifyMemberStatement(stmtAlt, { userId: "u_bob", encKid: KB, provider }), "malformed");
  });

  it("history, frozen and undefined fields are validated", async () => {
    const wsId = "ws_team";
    const log = await genesis(wsId, alice, KA);
    const fp = alice.idFp;
    await expectWsError(
      verifyWsLog(log, opts(wsId, { idHist: { u_alice: [{ idFp: fp, fromSeq: 3 }, { idFp: fp, fromSeq: 1 }] } })),
      "malformed",
    );
    await expectWsError(verifyWsLog(log, opts(wsId, { idHist: { u_alice: [{ idFp: "x", fromSeq: 0 }] } })), "malformed");
    await expectWsError(verifyWsLog(log, opts(wsId, { frozen: { [fp]: -1 } })), "malformed");
    await expectWsError(verifyWsLog(log, opts(wsId, { frozen: { nope: 1 } })), "malformed");
    await expectWsError(verifyWsLog([{ ...log[0]!, kp: undefined }], opts(wsId)), "malformed");
  });

  it("a genesis or migrated holder is held to this device's history too", async () => {
    const wsId = "ws_team";
    const hist = { u_alice: [{ idFp: bob.idFp, fromSeq: 0 }] };
    await expectWsError(verifyWsLog(await genesis(wsId, alice, KA), opts(wsId, { idHist: hist })), "member_key_changed");
    const migrated = await mk(alice, {
      wsId, log: [], type: "migrated", epoch: 1, wsPubKid: wsKid,
      wraps: [await member(alice, "u_alice", KA, 1)], wrapIndexDigest: "A".repeat(43), basis: "pinned",
    });
    await expectWsError(verifyWsLog([migrated], opts(wsId, { idHist: hist })), "member_key_changed");
  });

  it("signer_mismatch: your uref on another key's entry, or one key under two urefs", async () => {
    const wsId = "ws_team";
    let log = await genesis(wsId, alice, KA);
    log = await append(wsId, log, alice, { type: "add", member: await member(bob, "u_bob", KB, 2) });
    const selfBob = { identity: bob, homes: [] };
    // id told bob his uref; alice's entry claims it with alice's key.
    const liar = await forge(alice, {
      ...strip(log[1]!),
      signer: { uref: urefMaps[wsId]!.u_bob!, idPub: alice.idPub },
    });
    await expectWsError(verifyWsLog([log[0]!, liar], opts(wsId, { self: selfBob })), "signer_mismatch");
    // Bob signs one entry under his uref and one under another uref.
    const b1 = await append(wsId, log, bob, { type: "add", member: await member(null, "u_carol", KC, 3) });
    const b2 = await forge(bob, {
      ...strip(await mk(bob, { wsId, log: b1, type: "v2only" })),
      signer: { uref: urefMaps[wsId]!.u_srv!, idPub: bob.idPub },
    });
    await expectWsError(verifyWsLog([...b1, b2], opts(wsId, { self: selfBob })), "signer_mismatch");
  });

  it("pin: a shorter log is a rollback, another entry at the pinned seq is a fork", async () => {
    const wsId = "ws_team";
    let log = await genesis(wsId, alice, KA);
    log = await append(wsId, log, alice, { type: "add", member: await member(null, "u_bob", KB, 2) });
    const pin = { seq: 1, headHash: await wsLogEntryHash(log[1]!) };
    verified(await verifyWsLog(log, opts(wsId, { pin })));
    await expectWsError(verifyWsLog([log[0]!], opts(wsId, { pin })), "log_rollback");
    await expectWsError(verifyWsLog(null, opts(wsId, { pin })), "log_rollback");
    const branch = [
      log[0]!,
      await mk(alice, {
        wsId, log: [log[0]!], type: "add", member: await member(null, "u_carol", KC, 3),
      }),
    ];
    await expectWsError(verifyWsLog(branch, opts(wsId, { pin })), "log_fork");
    // A longer log that extends the pinned head is fine.
    const longer = await append(wsId, log, alice, { type: "v2only" });
    expect(verified(await verifyWsLog(longer, opts(wsId, { pin }))).head.seq).toBe(2);
  });

  // ── C2-1: bind ──────────────────────────────────────────────────

  /** A bind whose kp the server computed with ITS workspace key's MAC (it never held the real one). */
  async function serverBind(
    wsId: string,
    log: WsLogEntry[],
    by: IdentityKey,
    m: MemberIn,
  ): Promise<WsLogEntry[]> {
    const bare = await mk(by, { wsId, log, type: "bind", member: m });
    const kp = await bindProof(await srvMac(wsId), bare);
    return [...log, await forge(by, { ...strip(bare), kp })];
  }

  /** alice, srv (a keyholder the attacker controls) and bob holding a v1 wrap (no identity). */
  async function attackLog(wsId: string): Promise<WsLogEntry[]> {
    let log = await genesis(wsId, alice, KA);
    log = await append(wsId, log, alice, { type: "add", member: await member(srv, "u_srv", KS, 5) });
    log = await append(wsId, log, alice, { type: "add", member: await member(null, "u_bob", KB, 2) });
    return log;
  }

  it("bind_server_identity_on_wrap_holder_refused: another encKid than the wrap's is member_key_changed", async () => {
    const wsId = "ws_team";
    const log = await attackLog(wsId);
    const bad = await serverBind(wsId, log, srv, await member(srv, "u_bob", KS, 2));
    const err = await expectWsError(verifyWsLog(bad, opts(wsId)), "member_key_changed");
    expect(err.detail.userId).toBe("u_bob");
    expect(err.detail.idFp).toBe(srv.idFp);
  });

  it("bind_server_identity_on_wrap_holder_refused: right encKid but a kp the server computed itself binds nothing", async () => {
    const wsId = "ws_team";
    const log = await attackLog(wsId);
    const forged = await serverBind(wsId, log, srv, await member(srv, "u_bob", KB, 2));
    expect(forged.at(-1)!.kp).toBeDefined();
    const v = verified(await verifyWsLog(forged, opts(wsId, { mac: await wsMac(wsId) })));
    const bobM = v.members.find((m) => m.userId === "u_bob")!;
    expect(bobM.idFp).toBeNull();
    expect(bobM.claimedIdFp).toBe(srv.idFp);
    expect(bobM.status).toBe("unproven");
  });

  it("bind_without_kp_is_first_contact_not_keyholder", async () => {
    const wsId = "ws_team";
    const log = await attackLog(wsId);
    const bound = await append(wsId, log, alice, {
      type: "bind", member: await member(bob, "u_bob", KB, 2), // no mac: no kp
    });
    expect(bound.at(-1)!.kp).toBeUndefined();
    const v = verified(await verifyWsLog(bound, opts(wsId, { mac: await wsMac(wsId) })));
    const bobM = v.members.find((m) => m.userId === "u_bob")!;
    expect(bobM.status).toBe("unproven");
    expect(bobM.idFp).toBeNull();
    // Not a keyholder: his signature on the next entry is refused.
    const next = await mk(bob, {
      wsId, log: bound, type: "add", member: await member(null, "u_carol", KC, 3),
    });
    await expectWsError(verifyWsLog([...bound, next], opts(wsId, { mac: await wsMac(wsId) })), "signer_not_keyholder");
  });

  it("a valid bind seen by a verifier without the workspace MAC key is first contact too", async () => {
    const wsId = "ws_team";
    const log = await attackLog(wsId);
    const bound = await append(wsId, log, alice, {
      type: "bind", member: await member(bob, "u_bob", KB, 2), mac: await wsMac(wsId),
    });
    const noMac = verified(await verifyWsLog(bound, opts(wsId)));
    expect(noMac.members.find((m) => m.userId === "u_bob")!.status).toBe("unproven");
    const withMac = verified(await verifyWsLog(bound, opts(wsId, { mac: await wsMac(wsId) })));
    expect(withMac.members.find((m) => m.userId === "u_bob")!.idFp).toBe(bob.idFp);
    // The MAC of another workspace does not verify it either.
    const wrongWs = verified(await verifyWsLog(bound, opts(wsId, { mac: await wsMac("ws_other") })));
    expect(wrongWs.members.find((m) => m.userId === "u_bob")!.status).toBe("unproven");
  });

  // ── A new wrap for a holder bound by `bind` ─────────────────────

  /** attackLog, then alice binds bob with a real proof. */
  async function boundLog(wsId: string): Promise<WsLogEntry[]> {
    return append(wsId, await attackLog(wsId), alice, {
      type: "bind", member: await member(bob, "u_bob", KB, 2), mac: await wsMac(wsId),
    });
  }

  const bobOf = (v: WsLogVerification) => verified(v).members.find((m) => m.userId === "u_bob")!;

  it("an add restating a bound identity with a new wrap is read by everyone; without the MAC key it stays a claim", async () => {
    const wsId = "ws_team";
    const mac = await wsMac(wsId);
    const log = await append(wsId, await boundLog(wsId), alice, {
      type: "add", member: await member(bob, "u_bob", KB, 20),
    });
    const keyed = bobOf(await verifyWsLog(log, opts(wsId, { mac })));
    expect(keyed).toMatchObject({ idFp: bob.idFp, wrapHash: await wh(20) });
    const bare = bobOf(await verifyWsLog(log, opts(wsId)));
    expect(bare).toMatchObject({
      idFp: null, claimedIdFp: bob.idFp, status: "unproven", encKid: KB, wrapHash: await wh(20),
    });
    // Again, now onto another encryption key: still readable, still only a claim.
    const again = await append(wsId, log, alice, { type: "add", member: await member(bob, "u_bob", KC, 21) });
    expect(bobOf(await verifyWsLog(again, opts(wsId, { mac })))).toMatchObject({ idFp: bob.idFp, encKid: KC });
    expect(bobOf(await verifyWsLog(again, opts(wsId)))).toMatchObject({ idFp: null, claimedIdFp: bob.idFp, encKid: KC });
    // The claim gives no signing rights to a verifier that cannot check it.
    const signed = await append(wsId, again, bob, { type: "v2only" });
    verified(await verifyWsLog(signed, opts(wsId, { mac })));
    await expectWsError(verifyWsLog(signed, opts(wsId)), "bind_unverifiable");
  });

  it("only the claimed identity may be restated, and a new wrap is still required", async () => {
    const wsId = "ws_team";
    const mac = await wsMac(wsId);
    const log = await boundLog(wsId);
    const other = await append(wsId, log, alice, { type: "add", member: await member(srv, "u_bob", KB, 20) });
    await expectWsError(verifyWsLog(other, opts(wsId)), "member_key_changed");
    await expectWsError(verifyWsLog(other, opts(wsId, { mac })), "member_key_changed");
    const same = await append(wsId, log, alice, { type: "add", member: await member(bob, "u_bob", KB, 2) });
    await expectWsError(verifyWsLog(same, opts(wsId)), "duplicate_add");
    await expectWsError(verifyWsLog(same, opts(wsId, { mac })), "duplicate_add");
    // A device whose history says otherwise still prompts.
    const restated = await append(wsId, log, alice, { type: "add", member: await member(bob, "u_bob", KB, 20) });
    const idHist = { u_bob: [{ idFp: bobNew.idFp, fromSeq: 0 }] };
    await expectWsError(verifyWsLog(restated, opts(wsId, { idHist })), "member_key_changed");
  });

  it("a claim with no proof, or with a proof a keyed verifier rejects, is not upgraded by an add", async () => {
    const wsId = "ws_team";
    const mac = await wsMac(wsId);
    const noKp = await append(wsId, await attackLog(wsId), alice, {
      type: "bind", member: await member(bob, "u_bob", KB, 2),
    });
    const afterNoKp = await append(wsId, noKp, alice, { type: "add", member: await member(bob, "u_bob", KB, 20) });
    await expectWsError(verifyWsLog(afterNoKp, opts(wsId)), "member_key_changed");
    await expectWsError(verifyWsLog(afterNoKp, opts(wsId, { mac })), "member_key_changed");
    const forged = await serverBind(wsId, await attackLog(wsId), srv, await member(srv, "u_bob", KB, 2));
    const afterForged = await append(wsId, forged, srv, { type: "add", member: await member(srv, "u_bob", KB, 20) });
    await expectWsError(verifyWsLog(afterForged, opts(wsId, { mac })), "member_key_changed");
    // Without the key the forged proof cannot be judged: it remains a claim with no rights.
    expect(bobOf(await verifyWsLog(afterForged, opts(wsId)))).toMatchObject({ idFp: null, status: "unproven" });
  });

  it("a proof this verifier already refused does not become a claim again once its key stops applying", async () => {
    const wsId = "ws_team";
    const mac = await wsMac(wsId);
    let log = await serverBind(wsId, await attackLog(wsId), srv, await member(srv, "u_bob", KB, 2));
    // The rewrap records a commitment, so the key that judged the bind no longer applies.
    log = [...log, await mk(srv, {
      wsId, log, type: "rewrap", wskCommit: "A".repeat(43), keyringEpochs: [],
      wraps: [await member(alice, "u_alice", KA, 31), await member(srv, "u_srv", KS, 32)],
      heldBack: [urefMaps[wsId]!.u_bob!],
    })];
    log = await append(wsId, log, srv, { type: "add", member: await member(srv, "u_bob", KB, 20) });
    await expectWsError(verifyWsLog(log, opts(wsId, { mac, allowRotate: true })), "member_key_changed");
    // A verifier that never had a key cannot tell: still only a claim.
    expect(bobOf(await verifyWsLog(log, opts(wsId, { allowRotate: true })))).toMatchObject({ idFp: null });
  });

  it("another identity claimed for your own entry is still refused when you cannot check it", async () => {
    const wsId = "ws_team";
    const forged = await serverBind(wsId, await attackLog(wsId), srv, await member(srv, "u_bob", KB, 2));
    const log = await append(wsId, forged, srv, { type: "add", member: await member(srv, "u_bob", KB, 20) });
    const self = { identity: bob, homes: [] };
    await expectWsError(verifyWsLog(log, opts(wsId, { self })), "member_key_changed");
    // Your own identity restated is the honest case.
    const mine = await append(wsId, await boundLog(wsId), alice, {
      type: "add", member: await member(bob, "u_bob", KB, 20),
    });
    expect(bobOf(await verifyWsLog(mine, opts(wsId, { self })))).toMatchObject({ claimedIdFp: bob.idFp });
  });

  it("a bind for someone with another wrap, or for a non-keyholder, is refused", async () => {
    const wsId = "ws_team";
    const log = await attackLog(wsId);
    const mac = await wsMac(wsId);
    await expectWsError(
      verifyWsLog(
        await append(wsId, log, alice, { type: "bind", member: await member(bob, "u_bob", KB, 99), mac }),
        opts(wsId, { mac }),
      ),
      "bad_bind",
    );
    await expectWsError(
      verifyWsLog(
        await append(wsId, log, alice, { type: "bind", member: await member(carol, "u_carol", KC, 3), mac }),
        opts(wsId, { mac }),
      ),
      "bad_bind",
    );
  });

  it("bind_changing_idfp_is_d8, and accepting it per workspace lets the log through", async () => {
    const wsId = "ws_team";
    const mac = await wsMac(wsId);
    let log = await genesis(wsId, alice, KA);
    log = await append(wsId, log, alice, { type: "add", member: await member(bob, "u_bob", KB, 2) });
    log = await append(wsId, log, alice, {
      type: "bind", member: await member(bobNew, "u_bob", KB, 2), mac,
    });
    const err = await expectWsError(verifyWsLog(log, opts(wsId, { mac })), "member_key_changed");
    expect(err.detail.seq).toBe(2);
    expect(err.detail.idFp).toBe(bobNew.idFp);
    const accepted = verified(
      await verifyWsLog(
        log,
        opts(wsId, {
          mac,
          idHist: { u_bob: [{ idFp: bob.idFp, fromSeq: 1 }, { idFp: bobNew.idFp, fromSeq: err.detail.seq! }] },
        }),
      ),
    );
    const bobM = accepted.members.find((m) => m.userId === "u_bob")!;
    expect(bobM.idFp).toBe(bobNew.idFp);
    expect(bobM.status).toBe("pinned");
  });

  it("a device whose history contradicts the log's idFp is blocked (D8) even without an in-log change", async () => {
    const wsId = "ws_team";
    let log = await genesis(wsId, alice, KA);
    log = await append(wsId, log, alice, { type: "add", member: await member(bobNew, "u_bob", KB, 2) });
    await expectWsError(
      verifyWsLog(log, opts(wsId, { idHist: { u_bob: [{ idFp: bob.idFp, fromSeq: 0 }] } })),
      "member_key_changed",
    );
  });

  // ── C2-2: per workspace history and freeze ──────────────────────

  it("accept_in_ws_A_does_not_refuse_ws_B", async () => {
    const mac = (w: string): Promise<WorkspaceMacKey> => wsMac(w);
    // Both workspaces have bob at his old identity; bob also signs in B.
    const logB0 = await genesis("ws_B", alice, KA);
    let logB = await append("ws_B", logB0, alice, { type: "add", member: await member(bob, "u_bob", KB, 2) });
    logB = await append("ws_B", logB, bob, { type: "add", member: await member(null, "u_carol", KC, 3) });
    const histB = { u_bob: [{ idFp: bob.idFp, fromSeq: 1 }] };
    // The device accepted bob's NEW identity in workspace A. B's history is untouched.
    verified(await verifyWsLog(logB, opts("ws_B", { idHist: histB })));

    // Control: history is per workspace by design. Carry A's accepted history into B
    // and B's own log (bob at his old identity from seq 1) is blocked.
    await expectWsError(
      verifyWsLog(logB, opts("ws_B", { idHist: { u_bob: [{ idFp: bob.idFp, fromSeq: 0 }, { idFp: bobNew.idFp, fromSeq: 1 }] } })),
      "member_key_changed",
    );

    // B's log later binds bob to the new identity: blocked in B until accepted in B.
    const logB2 = await append("ws_B", logB, alice, {
      type: "bind", member: await member(bobNew, "u_bob", KB, 2), mac: await mac("ws_B"),
    });
    const err = await expectWsError(
      verifyWsLog(logB2, opts("ws_B", { idHist: histB, mac: await mac("ws_B") })),
      "member_key_changed",
    );
    verified(
      await verifyWsLog(
        logB2,
        opts("ws_B", {
          mac: await mac("ws_B"),
          idHist: { u_bob: [...histB.u_bob, { idFp: bobNew.idFp, fromSeq: err.detail.seq! }] },
        }),
      ),
    );
  });

  it("superseded_idfp_beyond_frozen_head_refused", async () => {
    const wsId = "ws_B";
    let log = await genesis(wsId, alice, KA);
    log = await append(wsId, log, alice, { type: "add", member: await member(bob, "u_bob", KB, 2) });
    log = await append(wsId, log, bob, { type: "add", member: await member(null, "u_carol", KC, 3) });
    // The device froze bob's old identity at its head pin, seq 1: his seq-2 entry is refused.
    await expectWsError(verifyWsLog(log, opts(wsId, { frozen: { [bob.idFp]: 1 } })), "superseded_signer");
    // Frozen at seq 2 or later it is honoured; so is everything he signed before the freeze.
    verified(await verifyWsLog(log, opts(wsId, { frozen: { [bob.idFp]: 2 } })));
  });

  // ── C2-5 / D5: homes ────────────────────────────────────────────

  async function homeSelf(wsId: string): Promise<VerifyWsLogOptions["self"]> {
    return { identity: alice, homes: [await homeCommitment("u_alice", wsId)] };
  }

  it("foreign_signed_migrated_listing_self_on_home_refused", async () => {
    const wsId = "ws_home";
    const migrated = await mk(srv, {
      wsId, log: [], type: "migrated", epoch: 1, wsPubKid: wsKid,
      wraps: [await member(alice, "u_alice", KA, 1), await member(srv, "u_srv", KS, 5)],
      wrapIndexDigest: "A".repeat(43), basis: "tofu",
    });
    await expectWsError(verifyWsLog([migrated], opts(wsId, { self: await homeSelf(wsId) })), "home_foreign_genesis");
    // Control: the same log on a workspace that is not a home verifies.
    verified(await verifyWsLog([migrated], opts(wsId, { self: { identity: alice, homes: [] } })));
    // A foreign genesis is refused the same way.
    const foreignGenesis = await genesis(wsId, srv, KS);
    await expectWsError(verifyWsLog(foreignGenesis, opts(wsId, { self: await homeSelf(wsId) })), "home_foreign_genesis");
  });

  it("home_ws_second_keyholder_refused", async () => {
    const wsId = "ws_home";
    let log = await genesis(wsId, alice, KA);
    verified(await verifyWsLog(log, opts(wsId, { self: await homeSelf(wsId) })));
    log = await append(wsId, log, alice, { type: "add", member: await member(null, "u_bob", KB, 2) });
    await expectWsError(verifyWsLog(log, opts(wsId, { self: await homeSelf(wsId) })), "home_ws_second_keyholder");
    // Control: a team workspace takes the same add.
    verified(await verifyWsLog(log, opts(wsId, { self: { identity: alice, homes: [] } })));
    // A migrated listing a second holder is refused on a home.
    const migrated = await mk(alice, {
      wsId, log: [], type: "migrated", epoch: 1, wsPubKid: wsKid,
      wraps: [await member(alice, "u_alice", KA, 1), await member(null, "u_bob", KB, 2)],
      wrapIndexDigest: "A".repeat(43), basis: "pinned",
    });
    await expectWsError(verifyWsLog([migrated], opts(wsId, { self: await homeSelf(wsId) })), "home_ws_second_keyholder");
    // A home that lists only you, migrated, is fine.
    const solo = await mk(alice, {
      wsId, log: [], type: "migrated", epoch: 1, wsPubKid: wsKid,
      wraps: [await member(alice, "u_alice", KA, 1)], wrapIndexDigest: "A".repeat(43), basis: "pinned",
    });
    expect(verified(await verifyWsLog([solo], opts(wsId, { self: await homeSelf(wsId) }))).isHome).toBe(true);
  });

  it("a home with no log is refused; a non-home with no log is absent", async () => {
    await expectWsError(verifyWsLog(null, opts("ws_home", { self: await homeSelf("ws_home") })), "home_unlogged");
    expect(await verifyWsLog(null, opts("ws_home", { self: { identity: alice, homes: [] } }))).toEqual({
      state: "absent",
    });
  });

  // ── Helpers ─────────────────────────────────────────────────────

  it("safetyNumber is symmetric, 12 groups of 5 digits, and differs per pair", async () => {
    const ab = await safetyNumber(alice.idFp, bob.idFp);
    expect(ab).toMatch(/^(\d{5} ){11}\d{5}$/);
    expect(await safetyNumber(bob.idFp, alice.idFp)).toBe(ab);
    expect(await safetyNumber(alice.idFp, carol.idFp)).not.toBe(ab);
    await expect(safetyNumber("short", bob.idFp)).rejects.toThrow();
  });

  it("wrapHash is SHA-256 of the bytes, base64url", async () => {
    const h = await wrapHash(new Uint8Array([1, 2, 3]));
    expect(h).toHaveLength(43);
    expect(h).toBe(toBase64Url(new Uint8Array(await crypto.subtle.digest("SHA-256", new Uint8Array([1, 2, 3])))));
    await expect(wrapHash(new Uint8Array())).rejects.toThrow();
  });

  // ── C2-12: another member's statement ───────────────────────────

  describe("member statements", () => {
    async function chain(id: IdentityKey, encKid: string, extraHomes: string[] = []) {
      const s0 = await createIdStatement(id, { prev: null, encKid, homes: [] });
      const s1 = await createIdStatement(id, { prev: s0, encKid, homes: extraHomes });
      return [s0, s1] as const;
    }
    const base = (id: IdentityKey, encKid: string) => ({
      userId: id.userId, encKid, provider,
    });

    it("member_stmt_rollback_refused: an older statement than the pinned seq", async () => {
      const [s0, s1] = await chain(bob, KB, [await homeCommitment("u_bob", "ws_x")]);
      const pinned = { idFp: bob.idFp, stmtSeq: 1, headHash: await idStatementHash(s1) };
      const ok = await verifyMemberStatement(s1, { ...base(bob, KB), pinned });
      expect(ok.change).toBe("none");
      await expectIdError(verifyMemberStatement(s0, { ...base(bob, KB), pinned }), "member_stmt_rollback");
    });

    it("another version of the pinned statement is a fork", async () => {
      const [s0, s1] = await chain(bob, KB);
      const alt = await createIdStatement(bob, {
        prev: s0, encKid: KB, homes: [await homeCommitment("u_bob", "ws_y")],
      });
      const pinned = { idFp: bob.idFp, stmtSeq: 1, headHash: await idStatementHash(s1) };
      await expectIdError(verifyMemberStatement(alt, { ...base(bob, KB), pinned }), "identity_fork");
    });

    it("first contact, changed identity, and a succession from the pinned key", async () => {
      const [, s1] = await chain(bob, KB);
      expect((await verifyMemberStatement(s1, base(bob, KB))).change).toBe("first_contact");

      const unrelated = await createIdStatement(bobNew, { prev: null, encKid: KB, homes: [] });
      const pinned = { idFp: bob.idFp, stmtSeq: 1 };
      expect((await verifyMemberStatement(unrelated, { ...base(bobNew, KB), pinned })).change).toBe("changed");

      const succession = await signSuccession(bob, bobNew.idPub);
      const linked = await createIdStatement(bobNew, { prev: null, encKid: KB, homes: [], succession });
      expect((await verifyMemberStatement(linked, { ...base(bobNew, KB), pinned })).change).toBe("succeeded");
    });

    it("a superseded identity's statement is refused, not offered as a change", async () => {
      const [, s1] = await chain(bob, KB);
      const pinned = { idFp: bobNew.idFp, stmtSeq: 0 };
      expect((await verifyMemberStatement(s1, { ...base(bob, KB), pinned })).change).toBe("changed");
      await expectIdError(
        verifyMemberStatement(s1, { ...base(bob, KB), pinned, superseded: [bob.idFp] }),
        "identity_superseded",
      );
    });

    it("refuses another user's statement, a wrong encKid, a bad signature, junk", async () => {
      const [s0] = await chain(bob, KB);
      await expectIdError(verifyMemberStatement(s0, { ...base(bob, KB), userId: "u_carol" }), "wrong_user");
      await expectIdError(verifyMemberStatement(s0, { ...base(bob, KC) }), "enc_kid_mismatch");
      await expectIdError(verifyMemberStatement({ ...s0, at: "2031-01-01T00:00:00Z" }, base(bob, KB)), "bad_signature");
      await expectIdError(verifyMemberStatement({ nope: 1 }, base(bob, KB)), "malformed");
      await expectIdError(
        verifyMemberStatement(s0, { ...base(bob, KB), pinned: { idFp: "x", stmtSeq: 0 } }),
        "malformed",
      );
    });
  });
});

function strip(e: WsLogEntry): Omit<WsLogEntry, "sig"> {
  const { sig: _sig, ...rest } = e;
  void _sig;
  return rest;
}
