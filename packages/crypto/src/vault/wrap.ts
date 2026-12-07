import { toBase64Url, fromBase64Url, toBuffer } from "./encoding.js";
import { WSK_BYTES, wdkV2, wmkV2, type WorkspaceMacKey } from "./blob.js";
import {
  computeKidForKey,
  derivePublicKeyFromPrivate,
  VaultKeyMismatchError,
} from "./keypair.js";
import { RSA_ALGORITHM, type DataKey } from "./types.js";

/** Plaintext of a workspace key wrap, after unwrapping with a member key. */
export interface WorkspaceWrapPayload {
  /** Base64url PKCS8 of the workspace RSA private key. */
  priv: string;
  /** Generation-2 workspace secret. Absent on a legacy wrap. */
  wsk?: Uint8Array;
}

const WRAP_TAG = "wk2";
const WSK_COMMIT_PREFIX = "dekimu/wsk-commit/v1|";

/**
 * Serialise `{ priv, wsk }` for wrapping to a member. The result is JSON, which
 * a legacy payload (a bare base64url PKCS8 string) can never be: base64url has
 * no `{`, so decodeWorkspaceWrap tells the two apart by the first character.
 */
export function encodeWorkspaceWrap(priv: string, wsk: Uint8Array): string {
  if (wsk.length !== WSK_BYTES) throw new Error(`wsk must be ${WSK_BYTES} bytes`);
  return JSON.stringify({ v: WRAP_TAG, priv, wsk: toBase64Url(wsk) });
}

/**
 * Parse a wrap plaintext, legacy or generation 2. Throws on a malformed one.
 *
 * Pass `{ requireWsk: true }` for any workspace already on zkv3. A legacy wrap
 * is a bare PKCS8, and the server can replay a member's old wrap ciphertext at
 * the same kid; without this flag that replay would silently hand the client
 * generation-1 (RSA-derived) keys again. The library cannot tell a replay from
 * a workspace that has not migrated yet, so the caller has to say.
 */
export function decodeWorkspaceWrap(
  plaintext: string,
  opts?: { requireWsk?: boolean },
): WorkspaceWrapPayload {
  if (!plaintext.startsWith("{")) {
    if (opts?.requireWsk) throw new Error("workspace wrap has no wsk");
    return { priv: plaintext };
  }
  let o: unknown;
  try {
    o = JSON.parse(plaintext);
  } catch {
    throw new Error("malformed workspace wrap");
  }
  const r = o as { v?: unknown; priv?: unknown; wsk?: unknown };
  if (r.v !== WRAP_TAG || typeof r.priv !== "string" || typeof r.wsk !== "string") {
    throw new Error("malformed workspace wrap");
  }
  let wsk: Uint8Array;
  try {
    wsk = fromBase64Url(r.wsk);
  } catch {
    throw new Error("malformed workspace wrap");
  }
  if (wsk.length !== WSK_BYTES) throw new Error("malformed workspace wrap");
  return { priv: r.priv, wsk };
}

// ── Wrap v3: a current epoch plus a keyring of older ones ──────────

/** Most keyring entries that may carry a private key before a rotation must drop one. */
export const WRAP_PRIV_SOFT_CAP = 8;
/** Most keyring entries that may carry a private key, even for an urgent rotation. */
export const WRAP_PRIV_HARD_CAP = 16;
/** Most keyring entries of any kind. */
export const WRAP_KEYRING_MAX = 64;

/** The workspace key epoch a wrap is currently written for. */
export interface WorkspaceWrapCurrent {
  epoch: number;
  /** Base64url PKCS8 of this epoch's workspace RSA private key. */
  priv: string;
  /** This epoch's secret. Absent only on a legacy generation-1 wrap. */
  wsk?: Uint8Array;
}

/**
 * An older epoch. `wsk` alone opens that epoch's member blobs; `priv` is only
 * needed for blobs sealed to the RSA key and for a generation-1 epoch, whose
 * data key derives from the private key. At least one of the two is present.
 */
export interface WorkspaceKeyringEntry {
  epoch: number;
  /** kid of the epoch's workspace public key. */
  kid: string;
  wsk?: Uint8Array;
  priv?: string;
}

/** What `encodeWorkspaceWrapV3` takes and `rotateWorkspaceWrap` returns. */
export interface WorkspaceWrapV3 {
  cur: WorkspaceWrapCurrent & { wsk: Uint8Array };
  /** Older epochs, newest first (strictly descending). */
  keyring: WorkspaceKeyringEntry[];
}

/** A decoded wrap of any generation. `cur.kid` is computed from `cur.priv`, never read from the wire. */
export interface DecodedWorkspaceWrap {
  cur: WorkspaceWrapCurrent & { kid: string };
  keyring: WorkspaceKeyringEntry[];
  /** How the plaintext was spelled: a bare PKCS8 (gen1), the `{priv, wsk}` form (wk2), or v3. */
  form: "gen1" | "wk2" | "v3";
}

const B64U_RE = /^[A-Za-z0-9_-]*$/;
const KID_RE = /^[A-Za-z0-9_-]{22}$/;
const RSA_MODULUS_BITS = 4096;

function canonicalWsk(s: unknown): Uint8Array {
  if (typeof s !== "string" || !B64U_RE.test(s)) throw new Error("malformed workspace wrap");
  let b: Uint8Array;
  try {
    b = fromBase64Url(s);
  } catch {
    throw new Error("malformed workspace wrap");
  }
  if (b.length !== WSK_BYTES || toBase64Url(b) !== s) throw new Error("malformed workspace wrap");
  return b;
}

/**
 * kid of the public key that belongs to a base64url PKCS8 workspace private key.
 * Throws VaultKeyMismatchError on a key that does not import or whose RSA
 * modulus is not 4096 bits (every workspace key is generated at that size; a
 * smaller one would weaken the wraps and inbound blobs it protects).
 */
export async function kidOfPrivatePkcs8(priv: string): Promise<string> {
  if (typeof priv !== "string" || priv === "" || !B64U_RE.test(priv)) {
    throw new VaultKeyMismatchError("workspace private key is malformed");
  }
  let key: CryptoKey;
  try {
    key = await crypto.subtle.importKey(
      "pkcs8",
      toBuffer(fromBase64Url(priv)),
      RSA_ALGORITHM,
      true,
      ["decrypt"],
    );
  } catch {
    throw new VaultKeyMismatchError("workspace private key is malformed");
  }
  if ((key.algorithm as RsaHashedKeyAlgorithm).modulusLength !== RSA_MODULUS_BITS) {
    throw new VaultKeyMismatchError("workspace private key is not a 4096-bit RSA key");
  }
  return computeKidForKey(await derivePublicKeyFromPrivate(key));
}

function sameBytes(a: Uint8Array, b: Uint8Array): boolean {
  return a.length === b.length && a.every((x, i) => x === b[i]);
}

/** True when two epochs of one wrap carry the same `wsk`: a reused secret would let an old epoch's holder open a newer epoch's data. */
function hasWskReuse(w: {
  cur: { wsk?: Uint8Array };
  keyring: readonly { wsk?: Uint8Array }[];
}): boolean {
  const all = [w.cur.wsk, ...w.keyring.map((k) => k.wsk)].filter((x): x is Uint8Array => x !== undefined);
  return all.some((a, i) => all.some((b, j) => i < j && sameBytes(a, b)));
}

function checkShape(w: {
  cur: { epoch: number };
  keyring: readonly WorkspaceKeyringEntry[];
}): void {
  const bad = (): never => {
    throw new Error("malformed workspace wrap");
  };
  const okEpoch = (n: unknown): boolean => Number.isSafeInteger(n) && (n as number) >= 0;
  if (!okEpoch(w.cur.epoch) || w.keyring.length > WRAP_KEYRING_MAX) bad();
  let prev = w.cur.epoch;
  let withPriv = 0;
  for (const k of w.keyring) {
    if (!okEpoch(k.epoch) || k.epoch >= prev) bad();
    prev = k.epoch;
    if (typeof k.kid !== "string" || !KID_RE.test(k.kid)) bad();
    if (k.wsk === undefined && k.priv === undefined) bad();
    if (k.wsk !== undefined && k.wsk.length !== WSK_BYTES) bad();
    if (k.priv !== undefined) {
      if (typeof k.priv !== "string" || k.priv === "") bad();
      withPriv++;
    }
  }
  if (withPriv > WRAP_PRIV_HARD_CAP) bad();
  if (hasWskReuse(w as { cur: { wsk?: Uint8Array }; keyring: readonly WorkspaceKeyringEntry[] })) bad();
}

/**
 * Serialise a generation-3 wrap plaintext for wrapping to a member:
 * `{v:3, cur:{epoch,priv,wsk}, keyring:[{epoch,kid,wsk?,priv?}…]}`, newest
 * epoch first. The plaintext is JSON, so it can never be mistaken for a bare
 * PKCS8; it carries the number 3 where the earlier JSON form carries "wk2".
 * Shape, caps, distinct secrets, 4096-bit keys and each keyring `kid` against
 * its `priv` are checked here, so a wrap the decoder would refuse is never
 * produced.
 */
export async function encodeWorkspaceWrapV3(w: WorkspaceWrapV3): Promise<string> {
  if (w.cur.wsk.length !== WSK_BYTES) throw new Error(`wsk must be ${WSK_BYTES} bytes`);
  if (typeof w.cur.priv !== "string" || w.cur.priv === "") throw new Error("malformed workspace wrap");
  checkShape(w);
  await kidOfPrivatePkcs8(w.cur.priv);
  for (const k of w.keyring) {
    if (k.priv !== undefined && (await kidOfPrivatePkcs8(k.priv)) !== k.kid) {
      throw new VaultKeyMismatchError("workspace wrap keyring kid does not match its private key");
    }
  }
  return JSON.stringify({
    v: 3,
    cur: { epoch: w.cur.epoch, priv: w.cur.priv, wsk: toBase64Url(w.cur.wsk) },
    keyring: w.keyring.map((k) => ({
      epoch: k.epoch,
      kid: k.kid,
      ...(k.wsk !== undefined ? { wsk: toBase64Url(k.wsk) } : {}),
      ...(k.priv !== undefined ? { priv: k.priv } : {}),
    })),
  });
}

function exactKeys(o: Record<string, unknown>, allowed: readonly string[], required: readonly string[]): void {
  for (const k of Object.keys(o)) if (!allowed.includes(k) || o[k] === undefined) throw new Error("malformed workspace wrap");
  for (const k of required) if (o[k] === undefined) throw new Error("malformed workspace wrap");
}

function asRecord(v: unknown): Record<string, unknown> {
  if (typeof v !== "object" || v === null || Array.isArray(v)) throw new Error("malformed workspace wrap");
  return v as Record<string, unknown>;
}

/**
 * Parse a wrap plaintext of any generation. A bare PKCS8 (generation 1) and the
 * `{priv, wsk}` form both read as `cur` at epoch 0 with an empty keyring, so a
 * caller handles one shape. Every keyring entry that carries `priv` must name
 * the kid of that key (VaultKeyMismatchError otherwise), and `cur.kid` is
 * computed from `cur.priv`.
 *
 * `requireWsk: true` refuses a generation-1 plaintext, as in decodeWorkspaceWrap:
 * the server can replay an old wrap ciphertext, so a caller whose workspace
 * already moved to wsk says so. Match `cur.wsk` and each keyring `wsk` against
 * the key log's commitments with verifyWrapAgainstLog before using any of them.
 */
export async function decodeWorkspaceWrapV3(
  plaintext: string,
  opts?: { requireWsk?: boolean },
): Promise<DecodedWorkspaceWrap> {
  if (!plaintext.startsWith("{")) {
    if (opts?.requireWsk) throw new Error("workspace wrap has no wsk");
    return {
      cur: { epoch: 0, priv: plaintext, kid: await kidOfPrivatePkcs8(plaintext) },
      keyring: [],
      form: "gen1",
    };
  }
  let o: unknown;
  try {
    o = JSON.parse(plaintext);
  } catch {
    throw new Error("malformed workspace wrap");
  }
  const r = asRecord(o);
  if (r.v === WRAP_TAG) {
    const legacy = decodeWorkspaceWrap(plaintext);
    return {
      cur: { epoch: 0, priv: legacy.priv, wsk: legacy.wsk, kid: await kidOfPrivatePkcs8(legacy.priv) },
      keyring: [],
      form: "wk2",
    };
  }
  if (r.v !== 3) throw new Error("malformed workspace wrap");
  exactKeys(r, ["v", "cur", "keyring"], ["cur", "keyring"]);
  const c = asRecord(r.cur);
  exactKeys(c, ["epoch", "priv", "wsk"], ["epoch", "priv", "wsk"]);
  if (typeof c.priv !== "string" || c.priv === "") throw new Error("malformed workspace wrap");
  if (!Array.isArray(r.keyring) || r.keyring.length > WRAP_KEYRING_MAX) throw new Error("malformed workspace wrap");
  const keyring: WorkspaceKeyringEntry[] = r.keyring.map((raw: unknown) => {
    const k = asRecord(raw);
    exactKeys(k, ["epoch", "kid", "wsk", "priv"], ["epoch", "kid"]);
    return {
      epoch: k.epoch as number,
      kid: k.kid as string,
      ...(k.wsk !== undefined ? { wsk: canonicalWsk(k.wsk) } : {}),
      ...(k.priv !== undefined ? { priv: k.priv as string } : {}),
    };
  });
  const cur = { epoch: c.epoch as number, priv: c.priv, wsk: canonicalWsk(c.wsk) };
  checkShape({ cur, keyring });
  for (const k of keyring) {
    if (k.priv !== undefined && (await kidOfPrivatePkcs8(k.priv)) !== k.kid) {
      throw new VaultKeyMismatchError("workspace wrap keyring kid does not match its private key");
    }
  }
  return { cur: { ...cur, kid: await kidOfPrivatePkcs8(cur.priv) }, keyring, form: "v3" };
}

function isWellFormedString(s: string): boolean {
  return !/[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/.test(s);
}

/**
 * The commitment a key log records for an epoch's secret:
 * base64url(SHA-256("dekimu/wsk-commit/v1|" + wsId + "|" + wsPubKid + "|" + wsk)),
 * with `wsk` appended as its 32 raw bytes after the final separator (not as
 * text): the hashed message is the UTF-8 of "dekimu/wsk-commit/v1|ws_test|" +
 * kid + "|" followed by the 32 bytes. Vector: wsId "ws_test", kid = 16 bytes of
 * 0x05 (base64url), wsk = 32 bytes of 0x09 gives
 * 4lTVMMU3rqOljIS9EgZ5yuKbM7wsOJ92s2P7wP-tDP0. A client
 * that unwraps a `wsk` compares it with the logged commitment before use, so a
 * keyholder cannot hand different members different secrets for one epoch.
 */
export async function wskCommit(wsId: string, wsPubKid: string, wsk: Uint8Array): Promise<string> {
  if (typeof wsId !== "string" || wsId === "" || !isWellFormedString(wsId)) {
    throw new Error("wsId must be a non-empty, well-formed string");
  }
  if (typeof wsPubKid !== "string" || !KID_RE.test(wsPubKid)) throw new Error("wsPubKid must be a 22-character kid");
  if (!(wsk instanceof Uint8Array) || wsk.length !== WSK_BYTES) throw new Error(`wsk must be ${WSK_BYTES} bytes`);
  const head = new TextEncoder().encode(`${WSK_COMMIT_PREFIX}${wsId}|${wsPubKid}|`);
  const msg = new Uint8Array(head.length + wsk.length);
  msg.set(head, 0);
  msg.set(wsk, head.length);
  return toBase64Url(new Uint8Array(await crypto.subtle.digest("SHA-256", toBuffer(msg))));
}

// ── Keys for an epoch whose private key was dropped ───────────────

/** A keyring entry's secret with the commitment the verified key log records for that epoch. */
export interface CommittedWorkspaceSecret {
  wsk: Uint8Array;
  /** `wskCommit` of this epoch in a verified log (`epochs[]` of verifyWsLog). `null` refuses. */
  wskCommit: string | null;
}

async function checkCommittedSecret(m: CommittedWorkspaceSecret, wsId: string, kid: string): Promise<Uint8Array> {
  // Copied before the await, so what was checked is what gets used. Not
  // `.slice()`: on a Node Buffer that returns a view of the same bytes.
  const wsk = m.wsk instanceof Uint8Array ? new Uint8Array(m.wsk) : m.wsk;
  const expected = m.wskCommit;
  if (typeof expected !== "string" || (await wskCommit(wsId, kid, wsk)) !== expected) {
    throw new VaultKeyMismatchError("workspace secret does not match the key log's commitment");
  }
  return wsk;
}

/**
 * The data key of deriveWorkspaceDataKeyV2 for a keyring entry that carries a
 * `wsk` but no `priv`. With no private key to check, the only thing that tells
 * a genuine secret from one a hostile server put in a forged wrap is the
 * commitment, so pass it from a log verifyWsLog accepted, never from the wrap
 * or the server. Meant for reading that epoch; write under the current one.
 * Throws VaultKeyMismatchError.
 */
export async function deriveCommittedWorkspaceDataKey(
  material: CommittedWorkspaceSecret,
  wsId: string,
  kid: string,
): Promise<DataKey & { gen: 2 }> {
  return wdkV2(await checkCommittedSecret(material, wsId, kid), wsId, kid);
}

/** The MAC key of deriveWorkspaceMacKeyV2, under the same checks as deriveCommittedWorkspaceDataKey. */
export async function deriveCommittedWorkspaceMacKey(
  material: CommittedWorkspaceSecret,
  wsId: string,
  kid: string,
): Promise<WorkspaceMacKey> {
  return wmkV2(await checkCommittedSecret(material, wsId, kid), wsId, kid);
}

export type WrapCapCode = "hard_cap" | "soft_cap" | "priv_cap" | "epoch_gap" | "wsk_reuse" | "bad_drop" | "kid_reuse";

/** A rotation cannot fit the wrap's size limits. `hard_cap` is for an administrator to resolve. */
export class WrapCapError extends Error {
  constructor(readonly code: WrapCapCode, message = `workspace wrap cap: ${code}`) {
    super(message);
    this.name = "WrapCapError";
  }
}

export interface RotateWrapOptions {
  /** The rotation clears a pending removal: the soft private-key cap then never refuses it. */
  clearsRotationDue?: boolean;
  /**
   * Epochs whose `priv` to drop from the new wrap. The caller asserts that no
   * inbound blob and no member blob whose data key derives from that private key
   * remains under the epoch; this function cannot know. Each named epoch must be
   * a keyring entry (the demoted current epoch included) that carries a `wsk`
   * and a `priv`; anything else is `bad_drop`.
   */
  dropPrivEpochs?: readonly number[];
}

/**
 * The wrap for epoch n+1: the old `cur` becomes the newest keyring entry (with
 * its `priv`), `next` becomes `cur`. `priv` is dropped only from the epochs
 * `dropPrivEpochs` names. Caps: more than 8 entries with `priv` is refused
 * (`soft_cap`) unless the rotation clears a pending removal, which may go up to
 * 16 (`priv_cap` beyond); more than 64 entries is `hard_cap`. The new `wsk`
 * must differ from every earlier one (`wsk_reuse`), and the new private key
 * must be a 4096-bit RSA key whose kid no earlier epoch used (`kid_reuse`).
 */
export async function rotateWorkspaceWrap(
  prev: { cur: WorkspaceWrapCurrent & { kid: string }; keyring: readonly WorkspaceKeyringEntry[] },
  next: { epoch: number; priv: string; wsk: Uint8Array },
  opts: RotateWrapOptions = {},
): Promise<WorkspaceWrapV3> {
  if (next.epoch !== prev.cur.epoch + 1) throw new WrapCapError("epoch_gap", "new epoch is not the next one");
  // The new key must be a 4096-bit RSA key (VaultKeyMismatchError otherwise) and a new one: a kid an
  // earlier epoch already used would let that epoch's holders open this epoch's inbound blobs.
  const nextKid = await kidOfPrivatePkcs8(next.priv);
  if (nextKid === prev.cur.kid || prev.keyring.some((k) => k.kid === nextKid)) {
    throw new WrapCapError("kid_reuse", "new epoch reuses an earlier workspace key");
  }
  if (next.wsk.length !== WSK_BYTES) throw new Error(`wsk must be ${WSK_BYTES} bytes`);
  const former: WorkspaceKeyringEntry = {
    epoch: prev.cur.epoch,
    kid: prev.cur.kid,
    priv: prev.cur.priv,
    ...(prev.cur.wsk !== undefined ? { wsk: prev.cur.wsk } : {}),
  };
  const keyring = [former, ...prev.keyring].map((k) => ({ ...k }));
  if (keyring.length > WRAP_KEYRING_MAX) throw new WrapCapError("hard_cap");
  if (hasWskReuse({ cur: { wsk: next.wsk }, keyring })) throw new WrapCapError("wsk_reuse");
  for (const epoch of opts.dropPrivEpochs ?? []) {
    const k = keyring.find((x) => x.epoch === epoch);
    if (!k || k.wsk === undefined || k.priv === undefined) {
      throw new WrapCapError("bad_drop", `epoch ${epoch} has no priv to drop, or no wsk to keep`);
    }
    delete k.priv;
  }
  const n = keyring.filter((k) => k.priv !== undefined).length;
  if (n > WRAP_PRIV_HARD_CAP) throw new WrapCapError("priv_cap");
  if (n > WRAP_PRIV_SOFT_CAP && !opts.clearsRotationDue) throw new WrapCapError("soft_cap");
  return { cur: { epoch: next.epoch, priv: next.priv, wsk: next.wsk }, keyring };
}
