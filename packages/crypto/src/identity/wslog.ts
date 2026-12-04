import { fromBase64Url, toBase64Url, toBuffer } from "../vault/encoding.js";
import type { WorkspaceMacKey } from "../vault/blob.js";
import type { Ed25519Provider } from "./ed25519.js";
import { homeCommitment, identityFingerprint } from "./identity.js";
import type { IdentityKey } from "./identity.js";
import { jcs } from "./jcs.js";

const crypto = globalThis.crypto;
const utf8 = (s: string): Uint8Array => new TextEncoder().encode(s);

/** Entry format tag. */
export const WSLOG_VERSION = "wslog1" as const;
/** Most entries a log may hold (plan D13). */
export const WSLOG_MAX = 512;

export type WsLogEntryType =
  | "genesis"
  | "migrated"
  | "add"
  | "bind"
  /** Reserved for Phase D: always refused today. */
  | "rotate"
  | "v2only";

/** A keyholder as the log records it. */
export interface WsLogMemberRecord {
  /** The member's reference in this workspace (userRef): a pseudonym issued by id. */
  uref: string;
  /** idFp of the member's identity, or null for a holder that has none yet. */
  idFp: string | null;
  /** kid of the RSA key the member's wrap is for. */
  encKid: string;
  /** wrapHash of the wrap's stored bytes. */
  wrapHash: string;
}

export interface WsLogEntry {
  v: typeof WSLOG_VERSION;
  wsId: string;
  seq: number;
  /** base64url(SHA-256(JCS(previous entry))), null at seq 0. */
  prev: string | null;
  type: WsLogEntryType;
  epoch: number;
  /** kid of the workspace public key; the same in every entry until a rotation exists. */
  wsPubKid: string;
  signer: { uref: string; idPub: string };
  /** genesis (the creator), add, bind. */
  member?: WsLogMemberRecord;
  /** migrated: every wrap that existed. */
  wraps?: WsLogMemberRecord[];
  /** migrated: digest of the wrap index the author read; opaque here, checked by id. */
  wrapIndexDigest?: string;
  /** migrated: how the author trusted the current workspace key. */
  basis?: "pinned" | "tofu";
  /** bind: HMAC under the workspace MAC key; see bindProof. */
  kp?: string;
  /** ISO 8601 time, informational. */
  at: string;
  /** Ed25519 by `signer.idPub` over JCS(entry with sig: null). */
  sig: string;
}

export type WsLogErrorCode =
  | "malformed"
  | "too_long"
  | "wrong_workspace"
  | "not_contiguous"
  | "bad_signature"
  | "signer_mismatch"
  | "signer_not_keyholder"
  | "superseded_signer"
  | "rotate_not_allowed"
  /** A member signed after a bind this verifier cannot check (no workspace MAC key yet). */
  | "bind_unverifiable"
  | "bad_genesis"
  | "bad_migrated"
  | "bad_bind"
  | "duplicate_add"
  | "epoch_changed"
  /** D8: a member's identity or encryption key changed. Blocked until the caller accepts it. */
  | "member_key_changed"
  | "home_unlogged"
  | "home_foreign_genesis"
  | "home_ws_second_keyholder"
  | "log_rollback"
  | "log_fork";

/**
 * A workspace log failed a check. Detail fields name the entry for the codes a
 * caller can act on: `member_key_changed` carries the member and the new idFp,
 * so accepting means recording `{ idFp, fromSeq: seq }` in that workspace's
 * history.
 */
export class WsLogError extends Error {
  constructor(
    readonly code: WsLogErrorCode,
    message = `workspace log check failed: ${code}`,
    readonly detail: {
      seq?: number;
      uref?: string;
      userId?: string | null;
      idFp?: string | null;
    } = {},
  ) {
    super(message);
    this.name = "WsLogError";
  }
}

function fail(
  code: WsLogErrorCode,
  note?: string,
  detail?: WsLogError["detail"],
): never {
  throw new WsLogError(
    code,
    note ? `workspace log check failed: ${code} (${note})` : undefined,
    detail,
  );
}

// ── Formats ───────────────────────────────────────────────────────

/** Canonical fixed-length base64url: see identity.ts; `sig` is not covered by any signature. */
function canonicalB64(re: RegExp): { test(s: string): boolean } {
  return { test: (s) => re.test(s) && toBase64Url(fromBase64Url(s)) === s };
}
const B64U_32 = canonicalB64(/^[A-Za-z0-9_-]{43}$/);
const B64U_64 = canonicalB64(/^[A-Za-z0-9_-]{86}$/);
const KID = canonicalB64(/^[A-Za-z0-9_-]{22}$/);

function isWellFormed(s: string): boolean {
  return !/[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/.test(s);
}

function requireId(name: string, value: unknown): asserts value is string {
  if (typeof value !== "string" || value === "" || !isWellFormed(value)) {
    throw new Error(`${name} must be a non-empty, well-formed string`);
  }
}

async function sha256B64u(bytes: Uint8Array): Promise<string> {
  return toBase64Url(
    new Uint8Array(await crypto.subtle.digest("SHA-256", toBuffer(bytes))),
  );
}

/** base64url(SHA-256(JCS(entry))): the `prev` value of the next entry. */
export async function wsLogEntryHash(entry: WsLogEntry): Promise<string> {
  return sha256B64u(utf8(jcs(entry)));
}

function signingBytes(entry: WsLogEntry): Uint8Array {
  return utf8(jcs({ ...entry, sig: null }));
}

function proofBytes(entry: WsLogEntry): Uint8Array {
  return utf8(jcs({ ...entry, sig: null, kp: null }));
}

// ── uref, wrapHash, kp ────────────────────────────────────────────

/**
 * The name a log uses for a user in one workspace:
 * base64url(HMAC-SHA-256(userKey, "uref1|" + wsId)).
 *
 * `userKey` is a random 32-byte secret that only the identity service holds
 * for that user and deletes with the account. Nothing in the log lets anyone
 * recompute a uref from a userId, so once the key is gone the entries cannot
 * be tied back to a person by anyone who lacks the key. Clients never compute
 * this: id hands them the uref of each member, and they check it through the
 * identity the log binds to it (see verifyWsLog `urefs`).
 */
export async function userRef(userKey: Uint8Array, wsId: string): Promise<string> {
  if (!(userKey instanceof Uint8Array) || userKey.length !== 32) {
    throw new Error("userKey must be 32 bytes");
  }
  requireId("wsId", wsId);
  const key = await crypto.subtle.importKey(
    "raw",
    toBuffer(userKey),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  return toBase64Url(
    new Uint8Array(await crypto.subtle.sign("HMAC", key, toBuffer(utf8(`uref1|${wsId}`)))),
  );
}

/** base64url(SHA-256(the wrap's stored bytes)). */
export async function wrapHash(rawWrap: Uint8Array): Promise<string> {
  if (!(rawWrap instanceof Uint8Array) || rawWrap.length === 0) {
    throw new Error("wrap bytes must be a non-empty Uint8Array");
  }
  return sha256B64u(rawWrap);
}

/**
 * The proof a `bind` carries: base64url(HMAC(wmk, JCS(entry with sig and kp
 * null))). Only a holder of the workspace private key can compute it, so a
 * server that never held that key cannot bind an identity to someone's wrap.
 */
export async function bindProof(
  mac: WorkspaceMacKey,
  entry: WsLogEntry,
): Promise<string> {
  return toBase64Url(
    new Uint8Array(await crypto.subtle.sign("HMAC", mac.key, toBuffer(proofBytes(entry)))),
  );
}

// ── Safety numbers ────────────────────────────────────────────────

/**
 * A number two people compare out of band, for a pair of identities: twelve
 * groups of five digits derived from SHA-512("safety1|" + the two idFps in
 * sorted order), five bytes per group mod 100000 (about 199 bits). The same
 * for both sides whichever one computes it.
 */
export async function safetyNumber(idFpA: string, idFpB: string): Promise<string> {
  for (const fp of [idFpA, idFpB]) {
    if (typeof fp !== "string" || !B64U_32.test(fp)) {
      throw new Error("idFp must be a base64url 32-byte value");
    }
  }
  const [lo, hi] = idFpA <= idFpB ? [idFpA, idFpB] : [idFpB, idFpA];
  const h = new Uint8Array(
    await crypto.subtle.digest("SHA-512", toBuffer(utf8(`safety1|${lo}|${hi}`))),
  );
  const groups: string[] = [];
  for (let i = 0; i < 12; i++) {
    let n = 0;
    for (let j = 0; j < 5; j++) n = n * 256 + h[i * 5 + j]!;
    groups.push(String(n % 100000).padStart(5, "0"));
  }
  return groups.join(" ");
}

// ── Shape ─────────────────────────────────────────────────────────

const ENTRY_KEYS = new Set([
  "v", "wsId", "seq", "prev", "type", "epoch", "wsPubKid", "signer",
  "member", "wraps", "wrapIndexDigest", "basis", "kp", "at", "sig",
]);
const TYPES = new Set<string>(["genesis", "migrated", "add", "bind", "rotate", "v2only"]);

function plainObject(v: unknown, what: string): Record<string, unknown> {
  if (typeof v !== "object" || v === null || Array.isArray(v)) fail("malformed", what);
  return v as Record<string, unknown>;
}

function parseMember(raw: unknown, what: string): WsLogMemberRecord {
  const m = plainObject(raw, what);
  if (Object.keys(m).length !== 4) fail("malformed", `${what} keys`);
  if (typeof m.uref !== "string" || !B64U_32.test(m.uref)) fail("malformed", `${what}.uref`);
  if (m.idFp !== null && (typeof m.idFp !== "string" || !B64U_32.test(m.idFp))) {
    fail("malformed", `${what}.idFp`);
  }
  if (typeof m.encKid !== "string" || !KID.test(m.encKid)) fail("malformed", `${what}.encKid`);
  if (typeof m.wrapHash !== "string" || !B64U_32.test(m.wrapHash)) {
    fail("malformed", `${what}.wrapHash`);
  }
  return m as unknown as WsLogMemberRecord;
}

/** Shape check of an entry that came from storage. Signatures are checked elsewhere. */
function parseEntry(raw: unknown): WsLogEntry {
  const e = plainObject(raw, "entry");
  for (const k of Object.keys(e)) {
    if (!ENTRY_KEYS.has(k) || e[k] === undefined) fail("malformed", `key ${k}`);
  }
  if (e.v !== WSLOG_VERSION) fail("malformed", "v");
  if (typeof e.wsId !== "string" || e.wsId === "" || !isWellFormed(e.wsId)) {
    fail("malformed", "wsId");
  }
  if (!Number.isSafeInteger(e.seq) || (e.seq as number) < 0) fail("malformed", "seq");
  if (e.prev !== null && (typeof e.prev !== "string" || !B64U_32.test(e.prev))) {
    fail("malformed", "prev");
  }
  if (typeof e.type !== "string" || !TYPES.has(e.type)) fail("malformed", "type");
  if (e.type === "rotate") fail("rotate_not_allowed");
  if (!Number.isSafeInteger(e.epoch) || (e.epoch as number) < 0) fail("malformed", "epoch");
  if (typeof e.wsPubKid !== "string" || !KID.test(e.wsPubKid)) fail("malformed", "wsPubKid");
  const signer = plainObject(e.signer, "signer");
  if (
    Object.keys(signer).length !== 2 ||
    typeof signer.uref !== "string" ||
    !B64U_32.test(signer.uref) ||
    typeof signer.idPub !== "string" ||
    !B64U_32.test(signer.idPub)
  ) {
    fail("malformed", "signer");
  }
  if (typeof e.at !== "string" || e.at === "" || e.at.length > 64 || !isWellFormed(e.at)) {
    fail("malformed", "at");
  }
  if (typeof e.sig !== "string" || !B64U_64.test(e.sig)) fail("malformed", "sig");

  // Which optional fields each type carries; anything else is refused.
  const allowed: Record<string, string[]> = {
    genesis: ["member"],
    migrated: ["wraps", "wrapIndexDigest", "basis"],
    add: ["member"],
    bind: ["member", "kp"],
    v2only: [],
  };
  const required: Record<string, string[]> = {
    genesis: ["member"],
    migrated: ["wraps", "wrapIndexDigest", "basis"],
    add: ["member"],
    bind: ["member"],
    v2only: [],
  };
  const optional = ["member", "wraps", "wrapIndexDigest", "basis", "kp"];
  for (const k of optional) {
    const present = e[k] !== undefined;
    if (present && !allowed[e.type]!.includes(k)) fail("malformed", `${e.type} with ${k}`);
    if (!present && required[e.type]!.includes(k)) fail("malformed", `${e.type} without ${k}`);
  }
  if (e.member !== undefined) {
    const m = parseMember(e.member, "member");
    if (e.type === "bind" && m.idFp === null) fail("malformed", "bind without idFp");
  }
  if (e.wraps !== undefined) {
    if (!Array.isArray(e.wraps) || e.wraps.length === 0 || e.wraps.length > WSLOG_MAX) {
      fail("malformed", "wraps");
    }
    e.wraps.forEach((w, i) => parseMember(w, `wraps[${i}]`));
  }
  if (
    e.wrapIndexDigest !== undefined &&
    (typeof e.wrapIndexDigest !== "string" || !B64U_32.test(e.wrapIndexDigest))
  ) {
    fail("malformed", "wrapIndexDigest");
  }
  if (e.basis !== undefined && e.basis !== "pinned" && e.basis !== "tofu") {
    fail("malformed", "basis");
  }
  if (e.kp !== undefined && (typeof e.kp !== "string" || !B64U_32.test(e.kp))) {
    fail("malformed", "kp");
  }
  return e as unknown as WsLogEntry;
}

// ── Building entries ──────────────────────────────────────────────

export interface CreateWsLogEntryInput {
  wsId: string;
  /**
   * The log as verified so far, empty for entry 0. It is not re-verified here:
   * pass the result of the last verifyWsLog (or entries you just created).
   */
  log: readonly WsLogEntry[];
  type: Exclude<WsLogEntryType, "rotate">;
  /** Entry 0 only. */
  epoch?: number;
  /** Entry 0 only: kid of the workspace public key. */
  wsPubKid?: string;
  /** Your own uref in this workspace, as id issued it (the entry's signer). */
  signerUref: string;
  /** genesis (yourself), add, bind. */
  member?: WsLogMemberRecord;
  /** migrated. */
  wraps?: WsLogMemberRecord[];
  wrapIndexDigest?: string;
  basis?: "pinned" | "tofu";
  /** bind: the epoch's workspace MAC key; without it the bind carries no `kp`. */
  mac?: WorkspaceMacKey;
  /** Defaults to now. */
  at?: string;
}

/** Create and sign the next entry of a workspace log as `identity`. */
export async function createWsLogEntry(
  identity: IdentityKey,
  input: CreateWsLogEntryInput,
): Promise<WsLogEntry> {
  requireId("wsId", input.wsId);
  const seq = input.log.length;
  const first = input.log[0];
  const head = input.log[seq - 1];
  if (seq >= WSLOG_MAX) fail("too_long");
  if (seq === 0 && input.type !== "genesis" && input.type !== "migrated") {
    fail("malformed", "entry 0 must be genesis or migrated");
  }
  if (seq > 0 && (input.type === "genesis" || input.type === "migrated")) {
    fail("malformed", `${input.type} after entry 0`);
  }
  const epoch = first ? first.epoch : input.epoch;
  const wsPubKid = first ? first.wsPubKid : input.wsPubKid;
  if (epoch === undefined || wsPubKid === undefined) {
    fail("malformed", "entry 0 needs epoch and wsPubKid");
  }
  if (first && (input.epoch !== undefined || input.wsPubKid !== undefined)) {
    fail("malformed", "epoch/wsPubKid after entry 0");
  }
  const entry: WsLogEntry = {
    v: WSLOG_VERSION,
    wsId: input.wsId,
    seq,
    prev: head ? await wsLogEntryHash(head) : null,
    type: input.type,
    epoch,
    wsPubKid,
    signer: { uref: input.signerUref, idPub: identity.idPub },
    ...(input.member ? { member: { ...input.member } } : {}),
    ...(input.wraps ? { wraps: input.wraps.map((w) => ({ ...w })) } : {}),
    ...(input.wrapIndexDigest !== undefined ? { wrapIndexDigest: input.wrapIndexDigest } : {}),
    ...(input.basis !== undefined ? { basis: input.basis } : {}),
    at: input.at ?? new Date().toISOString(),
    sig: "",
  };
  if (input.type === "bind" && input.mac) {
    if (input.mac.wsId !== input.wsId || input.mac.kid !== wsPubKid) {
      fail("bad_bind", "mac is for another workspace key");
    }
    entry.kp = await bindProof(input.mac, entry);
  }
  parseEntry({ ...entry, sig: "A".repeat(86) });
  entry.sig = toBase64Url(await identity.sign(signingBytes(entry)));
  return entry;
}

// ── Verification ──────────────────────────────────────────────────

/** Your own identity, for the home rules. */
export interface WsLogSelf {
  identity: IdentityKey;
  /** `homes` of your verified identity chain (verifyIdentity). */
  homes: readonly string[];
}

/** What this device last verified of the log. */
export interface WsLogPin {
  seq: number;
  headHash: string;
}

/** One step of what this device trusts for a member in this workspace. */
export interface IdHistoryItem {
  idFp: string;
  /** First log seq at which the device trusts this idFp for the member. */
  fromSeq: number;
}

export interface VerifyWsLogOptions {
  wsId: string;
  provider: Ed25519Provider;
  /**
   * userId → uref, as id answers it (so the server's word, not a proof). It is
   * how a uref is resolved to a person for `idHist`. A wrong answer cannot
   * pass quietly: the entry binds the uref to an idFp, and a device that
   * already trusts a different idFp for that userId gets `member_key_changed`;
   * for a person it has no history for, the answer is first contact, settled
   * by comparing safety numbers. A holder without a bound identity has nothing
   * to check it against.
   */
  urefs?: Readonly<Record<string, string>> | null;
  self?: WsLogSelf | null;
  /** This device's head pin of the workspace, if any. */
  pin?: WsLogPin | null;
  /**
   * This device's identity history per member, for THIS workspace only. Another
   * workspace's accepted change never appears here.
   */
  idHist?: Readonly<Record<string, readonly IdHistoryItem[]>> | null;
  /**
   * idFp → last log seq at which entries signed by it are still honoured. Set
   * when the device learns the identity was superseded.
   */
  frozen?: Readonly<Record<string, number>> | null;
  /** The workspace MAC key of the log's workspace key, to check `kp`. */
  mac?: WorkspaceMacKey | null;
}

export type WsMemberStatus =
  /** idFp is bound and matches this device's history for the member. */
  | "pinned"
  /** idFp is bound but this device has no history for the member: show the chip and pin it. */
  | "first_contact"
  /** A bind named an idFp but its proof was missing or not checkable: first contact only, no keyholder rights. */
  | "unproven"
  /** The holder has no identity bound yet. */
  | "unbound";

export interface WsLogMember {
  uref: string;
  /** The userId this device resolved the uref to, if any. */
  userId: string | null;
  /** Bound identity: the only one that may sign. */
  idFp: string | null;
  /** The idFp an unproven bind named. */
  claimedIdFp: string | null;
  encKid: string;
  wrapHash: string;
  /** seq of the entry that last changed this record. */
  sinceSeq: number;
  status: WsMemberStatus;
}

export type WsLogVerification =
  /** No log exists and none is required: the caller keeps its pre-log pins. */
  | { state: "absent" }
  | {
      state: "verified";
      wsId: string;
      head: WsLogPin;
      epoch: number;
      wsPubKid: string;
      /** A `v2only` entry exists: zkv1 is refused from here. */
      v2only: boolean;
      /** The workspace is one of your homes. */
      isHome: boolean;
      members: WsLogMember[];
    };

interface Holder extends WsLogMemberRecord {
  claimedIdFp: string | null;
  sinceSeq: number;
}

function checkHistory(
  hist: VerifyWsLogOptions["idHist"],
): Map<string, readonly IdHistoryItem[]> {
  const out = new Map<string, readonly IdHistoryItem[]>();
  if (!hist) return out;
  for (const [userId, items] of Object.entries(hist)) {
    if (!Array.isArray(items)) fail("malformed", "idHist");
    let last = -1;
    for (const it of items) {
      if (
        typeof it?.idFp !== "string" ||
        !B64U_32.test(it.idFp) ||
        !Number.isSafeInteger(it.fromSeq) ||
        it.fromSeq < last
      ) {
        fail("malformed", "idHist item");
      }
      last = it.fromSeq;
    }
    out.set(userId, items);
  }
  return out;
}

/**
 * Check a workspace's key log and return the state it justifies.
 *
 * Every entry is shaped strictly, signed by the identity it names, chained by
 * hash from seq 0 and bound to `wsId`; the workspace key kid and epoch never
 * change (rotation is Phase D, and a `rotate` entry is refused). A signer must
 * be a keyholder with a bound identity in the state before its entry.
 *
 * Member keys (the D8 rule): a member's idFp is only ever set by genesis,
 * migrated, add (all signed by a keyholder) or a `bind` whose `kp` verifies
 * under `mac`. A `bind` without a checkable proof is recorded as a claim
 * (`unproven`) and gives its holder no signing rights; a verifier without `mac`
 * that meets a later entry signed by such a holder throws `bind_unverifiable`
 * (not the hostile-log code), since it cannot tell yet.
 *
 * Member keys: any entry that would change a member's bound idFp, or name an
 * idFp the device's history for that member contradicts, throws
 * `member_key_changed` with the entry's seq and the new idFp; the caller
 * accepts per workspace by adding `{ idFp, fromSeq: seq }` to
 * `idHist[userId]`. A wrap replaced through `add` with the same bound idFp and
 * a new encKid needs no acceptance. A `bind` naming an encKid other than the
 * recorded wrap's is always refused and cannot be accepted: replace the wrap
 * with an `add`. An `add` that changes or removes a keyholder's identity is
 * accepted the same way as a changed idFp. A holder under YOUR uref carrying
 * another idFp is `member_key_changed` too, when id's `urefs` or your own
 * entries tell this verifier which uref is yours.
 *
 * Rollback and forks: with `pin`, a log shorter than `pin.seq` is
 * `log_rollback` and a different entry at `pin.seq` is `log_fork`.
 *
 * Homes (your own workspace): entry 0 must be signed by you, whether genesis
 * or migrated, the log must name only you, and a home with no log at all is
 * `home_unlogged`.
 *
 * Throws WsLogError. Never touches the vault itself.
 */
export async function verifyWsLog(
  log: unknown,
  opts: VerifyWsLogOptions,
): Promise<WsLogVerification> {
  const { wsId, provider, self, pin, mac } = opts;
  requireId("wsId", wsId);
  if (
    pin != null &&
    (!Number.isSafeInteger(pin.seq) || pin.seq < 0 || !B64U_32.test(pin.headHash ?? ""))
  ) {
    fail("malformed", "pin");
  }
  const hist = checkHistory(opts.idHist);
  const frozen = new Map<string, number>();
  for (const [fp, seq] of Object.entries(opts.frozen ?? {})) {
    if (!B64U_32.test(fp) || !Number.isSafeInteger(seq) || seq < 0) fail("malformed", "frozen");
    frozen.set(fp, seq);
  }
  const isHome =
    !!self &&
    self.homes.includes(await homeCommitment(self.identity.userId, wsId));

  if (log === undefined || log === null || (Array.isArray(log) && log.length === 0)) {
    if (pin != null) fail("log_rollback", "log missing");
    if (isHome) fail("home_unlogged");
    return { state: "absent" };
  }
  if (!Array.isArray(log)) fail("malformed", "log");
  if (log.length > WSLOG_MAX) fail("too_long");
  const entries = log.map(parseEntry);

  const first = entries[0]!;
  if (first.type !== "genesis" && first.type !== "migrated") {
    fail("bad_genesis", `entry 0 is ${first.type}`);
  }
  if (isHome && first.signer.idPub !== self!.identity.idPub) fail("home_foreign_genesis");

  const urefToUser = new Map<string, string>();
  for (const [userId, uref] of Object.entries(opts.urefs ?? {})) {
    if (typeof uref !== "string" || !B64U_32.test(uref) || urefToUser.has(uref)) {
      fail("malformed", "urefs");
    }
    urefToUser.set(uref, userId);
  }
  // Your own uref: every entry you signed must carry the same one, and it must
  // be the one id gave you, if it gave one.
  let selfUref: string | null = self ? (opts.urefs?.[self.identity.userId] ?? null) : null;
  if (self) {
    const own = new Set(
      entries.filter((e) => e.signer.idPub === self.identity.idPub).map((e) => e.signer.uref),
    );
    if (own.size > 1) fail("signer_mismatch", "one identity under several urefs");
    const [signed] = own;
    if (signed !== undefined) {
      if (selfUref !== null && selfUref !== signed) fail("signer_mismatch", "own uref");
      selfUref = signed;
    }
  }

  const userOf = (uref: string): string | null => urefToUser.get(uref) ?? null;
  const trustedAt = (userId: string | null, seq: number): string | undefined => {
    if (userId === null) return undefined;
    let found: string | undefined;
    for (const it of hist.get(userId) ?? []) if (it.fromSeq <= seq) found = it.idFp;
    return found;
  };
  /** The D8 gate for naming `idFp` for `uref` at `seq`; `bound` is its current idFp. */
  const gateKey = (uref: string, idFp: string, seq: number, bound: string | null): void => {
    const userId = userOf(uref);
    const trusted = trustedAt(userId, seq);
    const changed = bound !== null && bound !== idFp;
    if ((trusted !== undefined && trusted !== idFp) || (changed && trusted !== idFp)) {
      fail("member_key_changed", "identity changed", { seq, uref, userId, idFp });
    }
  };

  const state = new Map<string, Holder>();
  let v2only = false;
  const macOk = !!mac && mac.wsId === wsId && mac.kid === first.wsPubKid;
  const hashes: string[] = [];

  for (let i = 0; i < entries.length; i++) {
    const e = entries[i]!;
    if (e.wsId !== wsId) fail("wrong_workspace", `seq ${i}`);
    if (e.seq !== i) fail("not_contiguous", `seq ${e.seq} at ${i}`);
    if (i === 0) {
      if (e.prev !== null) fail("not_contiguous", "entry 0 prev");
      if (e.type !== "genesis" && e.type !== "migrated") {
        fail("bad_genesis", `entry 0 is ${e.type}`);
      }
    } else {
      if (e.prev !== hashes[i - 1]) fail("not_contiguous", `prev at ${i}`);
      if (e.type === "genesis" || e.type === "migrated") fail("bad_genesis", `${e.type} at ${i}`);
      if (e.epoch !== first.epoch || e.wsPubKid !== first.wsPubKid) fail("epoch_changed", `seq ${i}`);
    }

    // Signature and signer identity.
    const ok = await provider.verify(fromBase64Url(e.signer.idPub), signingBytes(e), fromBase64Url(e.sig));
    if (!ok) fail("bad_signature", `seq ${i}`);
    const signerFp = await identityFingerprint(e.signer.idPub);
    if (self && selfUref !== null) {
      const mine = e.signer.idPub === self.identity.idPub;
      if (mine !== (e.signer.uref === selfUref)) fail("signer_mismatch", `seq ${i}`);
    }
    const frozenAt = frozen.get(signerFp);
    if (frozenAt !== undefined && i > frozenAt) fail("superseded_signer", `seq ${i}`);

    // Home: entry 0 is yours, and nobody else is ever named.
    if (isHome) {
      const named = [e.member?.uref, ...(e.wraps ?? []).map((w) => w.uref)];
      if (named.some((u) => u !== undefined && u !== selfUref)) fail("home_ws_second_keyholder", `seq ${i}`);
      if (e.type === "add") fail("home_ws_second_keyholder", `add at ${i}`);
    }

    // Signer authority.
    if (i > 0) {
      const holder = state.get(e.signer.uref);
      if (!holder || holder.idFp !== signerFp) {
        // A bind this verifier cannot check is not hostile by itself: say so.
        if (holder && !macOk && holder.claimedIdFp === signerFp) fail("bind_unverifiable", `seq ${i}`);
        fail("signer_not_keyholder", `seq ${i}`);
      }
    }

    const sinceSeq = i;
    switch (e.type) {
      case "genesis": {
        const m = e.member!;
        if (m.uref !== e.signer.uref || m.idFp !== signerFp) fail("bad_genesis", "member is not the signer");
        gateKey(m.uref, signerFp, i, null);
        state.set(m.uref, { ...m, claimedIdFp: null, sinceSeq });
        break;
      }
      case "migrated": {
        const wraps = e.wraps!;
        if (new Set(wraps.map((w) => w.uref)).size !== wraps.length) fail("bad_migrated", "duplicate holder");
        const own = wraps.find((w) => w.uref === e.signer.uref);
        if (!own || own.idFp !== signerFp) fail("bad_migrated", "signer is not listed with its identity");
        for (const w of wraps) {
          if (w.idFp !== null) gateKey(w.uref, w.idFp, i, null);
          state.set(w.uref, { ...w, claimedIdFp: null, sinceSeq });
        }
        break;
      }
      case "add": {
        const m = e.member!;
        const cur = state.get(m.uref);
        if (cur) {
          if (cur.idFp === m.idFp && cur.encKid === m.encKid && cur.wrapHash === m.wrapHash) {
            fail("duplicate_add", `seq ${i}`);
          }
          // A replaced wrap keeps the member's identity: allowed (the signer is a
          // keyholder and the identity is unchanged). Any other change of
          // identity is D8: the device must already trust the new idFp for this
          // member here, which is how it is accepted.
          if (cur.idFp !== m.idFp) {
            const trusted = trustedAt(userOf(m.uref), i);
            if (m.idFp === null || trusted !== m.idFp) {
              fail("member_key_changed", "add changes a keyholder's identity", {
                seq: i, uref: m.uref, userId: userOf(m.uref), idFp: m.idFp,
              });
            }
          }
        }
        if (m.idFp !== null) gateKey(m.uref, m.idFp, i, cur?.idFp ?? null);
        state.set(m.uref, { ...m, claimedIdFp: null, sinceSeq });
        break;
      }
      case "bind": {
        const m = e.member!;
        const cur = state.get(m.uref);
        if (!cur) fail("bad_bind", "not a keyholder", { seq: i, uref: m.uref });
        if (m.wrapHash !== cur.wrapHash) fail("bad_bind", "wrap differs from the recorded one");
        if (m.encKid !== cur.encKid) {
          // The server cannot name a wrap's key for someone else: D8, never a chip.
          fail("member_key_changed", "bind names another encryption key", {
            seq: i, uref: m.uref, userId: userOf(m.uref), idFp: m.idFp,
          });
        }
        const newFp = m.idFp!;
        gateKey(m.uref, newFp, i, cur.idFp);
        const proven =
          macOk &&
          e.kp !== undefined &&
          (await crypto.subtle.verify(
            "HMAC",
            mac!.key,
            toBuffer(fromBase64Url(e.kp)),
            toBuffer(proofBytes(e)),
          ));
        if (proven) {
          state.set(m.uref, { ...cur, idFp: newFp, claimedIdFp: newFp, sinceSeq });
        } else if (cur.idFp === null) {
          state.set(m.uref, { ...cur, claimedIdFp: newFp, sinceSeq });
        }
        break;
      }
      case "v2only":
        v2only = true;
        break;
      case "rotate":
        fail("rotate_not_allowed");
    }
    hashes.push(await wsLogEntryHash(e));
  }

  if (self && selfUref !== null) {
    const holder = state.get(selfUref);
    if (holder && holder.idFp !== null && holder.idFp !== self.identity.idFp) {
      fail("member_key_changed", "another identity under your uref", {
        seq: holder.sinceSeq, uref: selfUref, userId: self.identity.userId, idFp: holder.idFp,
      });
    }
  }

  const headSeq = entries.length - 1;
  if (pin != null) {
    if (headSeq < pin.seq) fail("log_rollback", `head ${headSeq} < pinned ${pin.seq}`);
    if (hashes[pin.seq] !== pin.headHash) fail("log_fork", `seq ${pin.seq}`);
  }

  const members: WsLogMember[] = [...state.values()].map((h) => {
    const userId = userOf(h.uref);
    let status: WsMemberStatus;
    if (h.idFp !== null) {
      status = trustedAt(userId, headSeq) === h.idFp ? "pinned" : "first_contact";
    } else {
      status = h.claimedIdFp !== null ? "unproven" : "unbound";
    }
    return {
      uref: h.uref,
      userId,
      idFp: h.idFp,
      claimedIdFp: h.claimedIdFp,
      encKid: h.encKid,
      wrapHash: h.wrapHash,
      sinceSeq: h.sinceSeq,
      status,
    };
  });

  return {
    state: "verified",
    wsId,
    head: { seq: headSeq, headHash: hashes[headSeq]! },
    epoch: first.epoch,
    wsPubKid: first.wsPubKid,
    v2only,
    isHome,
    members,
  };
}
