/** A member's identity changes inside a workspace: freeze lifting, your own uref, and followKeyholderChanges. */
import { describe, it, expect, beforeAll } from "vitest";
import {
  deriveIdentityKey,
  createWsLogEntry,
  verifyWsLog,
  userRef,
  wrapHash,
  webCryptoEd25519 as provider,
  WsLogError,
} from "../src/identity/index.js";
import type {
  IdentityKey,
  WsLogEntry,
  CreateWsLogEntryInput,
  VerifyWsLogOptions,
  WsLogMemberRecord,
} from "../src/identity/index.js";
import { toBase64Url } from "../src/vault/encoding.js";
import {
  generateKeypair,
  computeKidForKey,
  exportPrivateKeyPkcs8,
  deriveWorkspaceMacKey,
} from "../src/vault/index.js";
import type { WorkspaceMacKey } from "../src/vault/index.js";

const wsId = "ws_team";
const b16 = (n: number): string => toBase64Url(new Uint8Array(16).fill(n));
let KID0: string;
const KID1 = b16(101);
const COMMIT = toBase64Url(new Uint8Array(32).fill(9));
const USERS = ["alice", "bob", "carol", "dave"] as const;
type User = (typeof USERS)[number];

const uref = {} as Record<User, string>;
let mac: WorkspaceMacKey;
/** Identities by name: `bob` is bob's first, `bob2` and `bob3` his later ones, `evil` the attacker's. */
const ids: Record<string, IdentityKey> = {};

async function identity(userId: string, seed: number): Promise<IdentityKey> {
  const k = await crypto.subtle.importKey(
    "raw", new Uint8Array(32).fill(seed), { name: "AES-GCM", length: 256 }, true, ["wrapKey", "unwrapKey"],
  );
  return deriveIdentityKey(k, userId, provider);
}

beforeAll(async () => {
  const pair = await generateKeypair();
  KID0 = await computeKidForKey(pair.publicKey);
  mac = await deriveWorkspaceMacKey(await exportPrivateKeyPkcs8(pair.privateKey), wsId, KID0);
  for (const [i, u] of USERS.entries()) uref[u] = await userRef(new Uint8Array(32).fill(i + 1), wsId);
  const who: Array<[string, User]> = [
    ["alice", "alice"], ["bob", "bob"], ["bob2", "bob"], ["bob3", "bob"],
    ["carol", "carol"], ["dave", "dave"], ["evil", "bob"], ["evil2", "carol"],
  ];
  for (const [i, [name, user]] of who.entries()) ids[name] = await identity(user, i + 20);
});

const rec = async (user: User, name: string | null, wrap = 1): Promise<WsLogMemberRecord> => ({
  uref: uref[user],
  idFp: name === null ? null : ids[name]!.idFp,
  encKid: b16(USERS.indexOf(user) + 1),
  wrapHash: await wrapHash(new Uint8Array([USERS.indexOf(user), wrap])),
});

/** Append an entry signed by identity `by` under `as`'s uref. */
async function add(
  log: WsLogEntry[],
  as: User,
  by: string,
  type: CreateWsLogEntryInput["type"],
  rest: Partial<CreateWsLogEntryInput> = {},
): Promise<WsLogEntry[]> {
  const entry = await createWsLogEntry(ids[by]!, {
    wsId, log, type, signerUref: uref[as],
    ...(log.length === 0 ? { epoch: 0, wsPubKid: KID0 } : {}),
    ...rest,
  });
  return [...log, entry];
}

const grant = async (
  log: WsLogEntry[], as: User, by: string, user: User, name: string | null, wrap = 1,
): Promise<WsLogEntry[]> => add(log, as, by, "add", { member: await rec(user, name, wrap) });

const rotate = async (
  log: WsLogEntry[], as: User, by: string, wraps: Array<[User, string]>, removed: User[] = [],
): Promise<WsLogEntry[]> =>
  add(log, as, by, "rotate", {
    epoch: 1, wsPubKid: KID1, wskCommit: COMMIT, heldBack: [], keyringEpochs: [0],
    removed: removed.map((u) => uref[u]),
    wraps: await Promise.all(wraps.map(([u, n]) => rec(u, n, 7))),
  });

/** alice creates, adds bob and carol. */
async function team(): Promise<WsLogEntry[]> {
  let log = await add([], "alice", "alice", "genesis", { member: await rec("alice", "alice") });
  log = await grant(log, "alice", "alice", "bob", "bob");
  return grant(log, "alice", "alice", "carol", "carol");
}

const base = (extra: Partial<VerifyWsLogOptions> = {}): VerifyWsLogOptions => ({
  wsId, provider, allowRotate: true,
  urefs: Object.fromEntries(USERS.map((u) => [u, uref[u]])),
  ...extra,
});

/** A verifier with no identity history: no urefs, no pins. */
const bare = (extra: Partial<VerifyWsLogOptions> = {}): VerifyWsLogOptions => ({
  wsId, provider, allowRotate: true, ...extra,
});

const self = (name: string): NonNullable<VerifyWsLogOptions["self"]> => ({ identity: ids[name]!, homes: [] });

/** A later identity is trusted from seq 3, past `team()`: where the log first names it. */
const hist = (m: Partial<Record<User, string[]>>): VerifyWsLogOptions["idHist"] =>
  Object.fromEntries(
    Object.entries(m).map(([u, names]) => [u, names!.map((n, i) => ({ idFp: ids[n]!.idFp, fromSeq: i * 3 }))]),
  );

async function code(p: Promise<unknown>): Promise<string> {
  const err = await p.then(() => null, (e: unknown) => e);
  if (err === null) return "ok";
  if (!(err instanceof WsLogError)) throw err;
  return err.code;
}

describe("a freeze lifts when someone else has signed past it", () => {
  /** The device pinned the head at seq 2 and froze bob's old identity there. */
  const carolDevice = (successors: string[]): VerifyWsLogOptions =>
    base({
      self: self("carol"),
      idHist: hist({ alice: ["alice"], bob: ["bob", ...successors] }),
      frozen: { [ids.bob!.idFp]: 2 },
    });

  it("old identity granted someone, then reset and was re-granted by a trusted member", async () => {
    let log = await team();
    log = await grant(log, "bob", "bob", "dave", "dave");
    log = await grant(log, "alice", "alice", "bob", "bob2", 2);
    expect(await code(verifyWsLog(log, carolDevice(["bob2"])))).toBe("ok");
  });

  it("old identity hands over with an add and the new one rotates", async () => {
    let log = await team();
    log = await grant(log, "bob", "bob", "bob", "bob2", 2);
    log = await rotate(log, "bob", "bob2", [["alice", "alice"], ["bob", "bob2"], ["carol", "carol"]]);
    expect(await code(verifyWsLog(log, carolDevice(["bob2"])))).toBe("ok");
  });

  it("a handover signed by the old identity alone lifts nothing", async () => {
    let log = await team();
    log = await grant(log, "bob", "bob", "bob", "bob2", 2);
    expect(await code(verifyWsLog(log, carolDevice(["bob2"])))).toBe("superseded_signer");
  });

  it("a member the old identity planted cannot vouch", async () => {
    let log = await team();
    log = await grant(log, "bob", "bob", "dave", "dave");
    log = await grant(log, "dave", "dave", "bob", "bob2", 2);
    expect(await code(verifyWsLog(log, carolDevice(["bob2"])))).toBe("superseded_signer");
  });

  it("an add installing an identity this device never accepted does not vouch", async () => {
    let log = await team();
    log = await grant(log, "bob", "bob", "dave", "dave");
    log = await grant(log, "alice", "alice", "bob", "evil", 2);
    expect(await code(verifyWsLog(log, carolDevice(["bob2"])))).not.toBe("ok");
  });

  it("the old identity cannot sign after the vouching entry", async () => {
    let log = await team();
    log = await grant(log, "alice", "alice", "bob", "bob2", 2);
    log = await grant(log, "bob", "bob", "dave", "dave");
    expect(await code(verifyWsLog(log, carolDevice(["bob2"])))).not.toBe("ok");
  });

  it("two frozen identities cannot vouch for each other", async () => {
    let log = await team();
    log = await grant(log, "bob", "bob", "carol", "evil2", 2);
    log = await grant(log, "carol", "evil2", "bob", "bob2", 2);
    const opts = base({
      self: self("alice"),
      idHist: hist({ bob: ["bob", "bob2"], carol: ["carol", "evil2"] }),
      frozen: { [ids.bob!.idFp]: 2, [ids.evil2!.idFp]: 2 },
    });
    expect(await code(verifyWsLog(log, opts))).toBe("superseded_signer");
  });
});

describe("your own uref", () => {
  const bobDevice = (name: string): VerifyWsLogOptions =>
    base({ self: self(name), idHist: hist({ alice: ["alice"] }) });

  it("reset and re-granted", async () => {
    const log = await grant(await team(), "alice", "alice", "bob", "bob2", 2);
    expect(await code(verifyWsLog(log, bobDevice("bob2")))).toBe("ok");
  });

  it("had signed an entry before the reset", async () => {
    let log = await grant(await team(), "bob", "bob", "dave", "dave");
    log = await grant(log, "alice", "alice", "bob", "bob2", 2);
    expect(await code(verifyWsLog(log, bobDevice("bob2")))).toBe("ok");
  });

  it("two resets", async () => {
    let log = await grant(await team(), "alice", "alice", "bob", "bob2", 2);
    log = await grant(log, "bob", "bob2", "dave", "dave");
    log = await grant(log, "alice", "alice", "bob", "bob3", 3);
    expect(await code(verifyWsLog(log, bobDevice("bob3")))).toBe("ok");
  });

  it("never trusts another identity on your uref", async () => {
    const log = await grant(await team(), "alice", "alice", "bob", "evil", 2);
    expect(await code(verifyWsLog(log, bobDevice("bob")))).toBe("member_key_changed");
  });

  it("nor one swapped in after yours and swapped back", async () => {
    let log = await grant(await team(), "alice", "alice", "bob", "evil", 2);
    log = await grant(log, "alice", "alice", "bob", "bob", 3);
    expect(await code(verifyWsLog(log, bobDevice("bob")))).toBe("member_key_changed");
  });

  it("an old identity of yours signing after the re-grant is refused", async () => {
    let log = await grant(await team(), "alice", "alice", "bob", "bob2", 2);
    log = await grant(log, "bob", "bob", "dave", "dave");
    expect(await code(verifyWsLog(log, bobDevice("bob2")))).not.toBe("ok");
  });
});

describe("followKeyholderChanges", () => {
  const follow = bare({ followKeyholderChanges: true });

  async function resetThenRotate(): Promise<WsLogEntry[]> {
    const log = await grant(await team(), "alice", "alice", "bob", "bob2", 2);
    return rotate(log, "alice", "alice", [["alice", "alice"], ["bob", "bob2"], ["carol", "carol"]]);
  }

  it("off: a changed identity is still refused", async () => {
    expect(await code(verifyWsLog(await resetThenRotate(), bare()))).toBe("member_key_changed");
  });

  it("on: a reset member is followed, and may sign", async () => {
    expect(await code(verifyWsLog(await resetThenRotate(), follow))).toBe("ok");
    let log = await grant(await team(), "alice", "alice", "bob", "bob2", 2);
    log = await grant(log, "bob", "bob2", "dave", "dave");
    expect(await code(verifyWsLog(log, follow))).toBe("ok");
  });

  it("on: the old identity no longer signs", async () => {
    let log = await grant(await team(), "alice", "alice", "bob", "bob2", 2);
    log = await grant(log, "bob", "bob", "dave", "dave");
    expect(await code(verifyWsLog(log, follow))).toBe("signer_not_keyholder");
  });

  /** carol points bob's uref at her own key, then alice removes carol. */
  async function planted(): Promise<WsLogEntry[]> {
    const log = await grant(await team(), "carol", "carol", "bob", "evil", 2);
    return add(log, "alice", "alice", "remove", { uref: uref.carol });
  }

  it("on: a re-pointed identity cannot sign once its installer is removed", async () => {
    const log = await grant(await planted(), "bob", "evil", "dave", "dave");
    expect(await code(verifyWsLog(log, follow))).toBe("signer_not_keyholder");
  });

  it("on: nor after a rotate drops the installer", async () => {
    let log = await grant(await team(), "carol", "carol", "bob", "evil", 2);
    log = await rotate(log, "alice", "alice", [["alice", "alice"], ["bob", "evil"]], ["carol"]);
    log = await grant(log, "bob", "evil", "dave", "dave");
    expect(await code(verifyWsLog(log, follow))).toBe("signer_not_keyholder");
  });

  it("on: a current keyholder's re-grant renews it", async () => {
    let log = await grant(await planted(), "alice", "alice", "bob", "evil", 3);
    log = await grant(log, "bob", "evil", "dave", "dave");
    expect(await code(verifyWsLog(log, follow))).toBe("ok");
  });

  it("on: handing over to another key keeps the limit", async () => {
    let log = await grant(await team(), "carol", "carol", "bob", "evil", 2);
    log = await grant(log, "bob", "evil", "bob", "bob3", 3);
    log = await add(log, "alice", "alice", "remove", { uref: uref.carol });
    log = await grant(log, "bob", "bob3", "dave", "dave");
    expect(await code(verifyWsLog(log, follow))).toBe("signer_not_keyholder");
  });

  it("on: two planted identities cannot renew each other", async () => {
    let log = await grant(await team(), "alice", "alice", "dave", "dave");
    log = await grant(log, "carol", "carol", "bob", "evil", 2);
    log = await grant(log, "bob", "evil", "dave", "bob3", 2);
    log = await grant(log, "dave", "bob3", "bob", "evil", 3);
    log = await add(log, "alice", "alice", "remove", { uref: uref.carol });
    log = await grant(log, "bob", "evil", "dave", "dave", 9);
    expect(await code(verifyWsLog(log, follow))).toBe("signer_not_keyholder");
  });

  it("on: dropping the member first and adding the key again keeps the limit", async () => {
    let log = await rotate(await team(), "carol", "carol", [["alice", "alice"], ["carol", "carol"]], ["bob"]);
    log = await grant(log, "carol", "carol", "bob", "evil", 2);
    log = await add(log, "alice", "alice", "remove", { uref: uref.carol });
    log = await grant(log, "bob", "evil", "dave", "dave");
    expect(await code(verifyWsLog(log, follow))).toBe("signer_not_keyholder");
  });

  it("on: whoever a planted identity adds is limited too, and cannot renew it", async () => {
    let log = await grant(await team(), "carol", "carol", "bob", "evil", 2);
    log = await grant(log, "bob", "evil", "dave", "bob3");
    log = await grant(log, "dave", "bob3", "bob", "evil", 3);
    log = await add(log, "alice", "alice", "remove", { uref: uref.carol });
    log = await grant(log, "bob", "evil", "alice", "alice", 9);
    expect(await code(verifyWsLog(log, follow))).toBe("signer_not_keyholder");
  });

  it("on: so is an identity a planted one binds", async () => {
    let log = await grant(await team(), "alice", "alice", "dave", null);
    log = await grant(log, "carol", "carol", "bob", "evil", 2);
    log = await add(log, "bob", "evil", "bind", { member: await rec("dave", "bob3"), mac });
    log = await grant(log, "dave", "bob3", "bob", "evil", 3);
    log = await add(log, "alice", "alice", "remove", { uref: uref.carol });
    log = await grant(log, "bob", "evil", "alice", "alice", 9);
    expect(await code(verifyWsLog(log, bare({ followKeyholderChanges: true, mac })))).toBe("signer_not_keyholder");
  });

  it("on: refused together with an identity history", async () => {
    const opts = bare({ followKeyholderChanges: true, idHist: hist({ bob: ["bob"] }) });
    expect(await code(verifyWsLog(await team(), opts))).toBe("malformed");
  });

  it("on: never another identity on your own uref", async () => {
    const log = await grant(await team(), "alice", "alice", "bob", "evil", 2);
    const opts = base({ self: self("bob"), followKeyholderChanges: true });
    expect(await code(verifyWsLog(log, opts))).toBe("member_key_changed");
  });
});
