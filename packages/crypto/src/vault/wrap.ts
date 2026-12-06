import { toBase64Url, fromBase64Url, toBuffer } from "./encoding.js";
import { WSK_BYTES } from "./blob.js";
import {
  computeKidForKey,
  derivePublicKeyFromPrivate,
  VaultKeyMismatchError,
} from "./keypair.js";
import { RSA_ALGORITHM } from "./types.js";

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

/** kid of the public key that belongs to a base64url PKCS8 workspace private key. Throws on a key that does not import. */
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
  return computeKidForKey(await derivePublicKeyFromPrivate(key));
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
}

/**
 * Serialise a generation-3 wrap plaintext for wrapping to a member:
 * `{v:3, cur:{epoch,priv,wsk}, keyring:[{epoch,kid,wsk?,priv?}…]}`, newest
 * epoch first. The plaintext is JSON, so it can never be mistaken for a bare
 * PKCS8; it carries the number 3 where the earlier JSON form carries "wk2".
 * Shape and caps are checked here; each keyring `kid` against its `priv` is
 * checked by decodeWorkspaceWrapV3.
 */
export function encodeWorkspaceWrapV3(w: WorkspaceWrapV3): string {
  if (w.cur.wsk.length !== WSK_BYTES) throw new Error(`wsk must be ${WSK_BYTES} bytes`);
  if (typeof w.cur.priv !== "string" || w.cur.priv === "") throw new Error("malformed workspace wrap");
  checkShape(w);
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

/**
 * The commitment a key log records for an epoch's secret:
 * base64url(SHA-256("dekimu/wsk-commit/v1|" + wsId + "|" + wsPubKid + "|" + wsk)),
 * with `wsk` appended as its 32 raw bytes after the final separator. A client
 * that unwraps a `wsk` compares it with the logged commitment before use, so a
 * keyholder cannot hand different members different secrets for one epoch.
 */
export async function wskCommit(wsId: string, wsPubKid: string, wsk: Uint8Array): Promise<string> {
  if (typeof wsId !== "string" || wsId === "") throw new Error("wsId must be a non-empty string");
  if (typeof wsPubKid !== "string" || !KID_RE.test(wsPubKid)) throw new Error("wsPubKid must be a 22-character kid");
  if (!(wsk instanceof Uint8Array) || wsk.length !== WSK_BYTES) throw new Error(`wsk must be ${WSK_BYTES} bytes`);
  const head = new TextEncoder().encode(`${WSK_COMMIT_PREFIX}${wsId}|${wsPubKid}|`);
  const msg = new Uint8Array(head.length + wsk.length);
  msg.set(head, 0);
  msg.set(wsk, head.length);
  return toBase64Url(new Uint8Array(await crypto.subtle.digest("SHA-256", toBuffer(msg))));
}

export type WrapCapCode = "hard_cap" | "soft_cap" | "priv_cap" | "epoch_gap";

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
  /** Epochs whose inbound census is zero: their `priv` may be dropped to make room. */
  inboundClear?: ReadonlySet<number>;
}

/**
 * The wrap for epoch n+1: the old `cur` becomes the newest keyring entry (with
 * its `priv`), `next` becomes `cur`. Caps (spec: soft 8 / hard 16 entries with
 * `priv`, 64 entries in all): when too many entries carry `priv`, the oldest
 * entry that has a `wsk` and a clear inbound census loses its `priv`; a
 * rotation that clears a pending removal then goes on up to 16 such entries,
 * any other is refused (`soft_cap`). More than 64 entries is `hard_cap`.
 */
export function rotateWorkspaceWrap(
  prev: { cur: WorkspaceWrapCurrent & { kid: string }; keyring: readonly WorkspaceKeyringEntry[] },
  next: { epoch: number; priv: string; wsk: Uint8Array },
  opts: RotateWrapOptions = {},
): WorkspaceWrapV3 {
  if (next.epoch !== prev.cur.epoch + 1) throw new WrapCapError("epoch_gap", "new epoch is not the next one");
  if (next.wsk.length !== WSK_BYTES) throw new Error(`wsk must be ${WSK_BYTES} bytes`);
  const former: WorkspaceKeyringEntry = {
    epoch: prev.cur.epoch,
    kid: prev.cur.kid,
    priv: prev.cur.priv,
    ...(prev.cur.wsk !== undefined ? { wsk: prev.cur.wsk } : {}),
  };
  const keyring = [former, ...prev.keyring].map((k) => ({ ...k }));
  if (keyring.length > WRAP_KEYRING_MAX) throw new WrapCapError("hard_cap");
  const withPriv = (): number => keyring.filter((k) => k.priv !== undefined).length;
  for (let i = keyring.length - 1; i >= 0 && withPriv() > WRAP_PRIV_SOFT_CAP; i--) {
    const k = keyring[i]!;
    if (k.priv !== undefined && k.wsk !== undefined && opts.inboundClear?.has(k.epoch)) delete k.priv;
  }
  const n = withPriv();
  if (n > WRAP_PRIV_HARD_CAP) throw new WrapCapError("priv_cap");
  if (n > WRAP_PRIV_SOFT_CAP && !opts.clearsRotationDue) throw new WrapCapError("soft_cap");
  return { cur: { epoch: next.epoch, priv: next.priv, wsk: next.wsk }, keyring };
}
