import { fromBase64Url, toBase64Url, toBuffer } from "../vault/encoding.js";
import type { Ed25519Provider } from "./ed25519.js";
import { jcs } from "./jcs.js";

const crypto = globalThis.crypto;
const utf8 = (s: string): Uint8Array => new TextEncoder().encode(s);

/** HKDF `info` of the identity seed. Changing it changes every identity. */
export const ID_INFO = "dekimu/id/v1";
/** Statement format tag. */
export const ID_STMT_VERSION = "idstmt1" as const;
/**
 * Most statements an identity chain may hold. At the cap no statement can be
 * appended (a new home or encryption kid); only a vault re-key, which starts a
 * new chain for the new identity, moves past it.
 */
export const ID_CHAIN_MAX = 16;

/**
 * A user's identity key, derived from their vault key and never stored:
 * idSeed = HKDF-SHA256(ikm = raw vault key, salt = userId, info = "dekimu/id/v1"),
 * used as an Ed25519 seed.
 */
export interface IdentityKey {
  readonly userId: string;
  /** Raw 32-byte Ed25519 public key. */
  readonly publicKey: Uint8Array;
  /** base64url of `publicKey`. */
  readonly idPub: string;
  /** base64url(SHA-256(publicKey)). */
  readonly idFp: string;
  sign(message: Uint8Array): Promise<Uint8Array>;
}

/** Re-key link: the previous identity signs over its successor. */
export interface IdSuccession {
  fromIdPub: string;
  /** Ed25519 by `fromIdPub` over JCS {v:"succ1", userId, toIdPub}. */
  sig: string;
}

/** One statement of an identity chain, stored next to the vault bundle. */
export interface IdStatement {
  v: typeof ID_STMT_VERSION;
  seq: number;
  /** base64url(SHA-256(JCS(previous statement))), null at seq 0. */
  prev: string | null;
  userId: string;
  idPub: string;
  /** kid of the user's RSA encryption key at the time of the statement. */
  encKid: string;
  /** Home-workspace commitments (homeCommitment); each statement keeps all of the previous one's. */
  homes: string[];
  /** Only at seq 0, after a re-key that was not caused by a leaked phrase. */
  succession?: IdSuccession;
  /**
   * After a re-key caused by a leaked phrase: the idFp of the identity this one
   * replaces. Seq 0 carries it and every later statement of the chain repeats
   * it unchanged (a verifier sees only a member's head statement). No
   * succession signature is possible then (the
   * old identity derives from the leaked key), so this is a claim, not a proof:
   * the user's own devices accept it on other evidence, and a co-member treats
   * the change as a new identity that needs the usual acceptance.
   */
  leakedPredecessor?: string;
  /** ISO 8601 time, informational. */
  at: string;
  /** Ed25519 by `idPub` over JCS(statement with sig: null). */
  sig: string;
}

export type IdentityErrorCode =
  | "malformed"
  | "too_long"
  | "not_contiguous"
  | "wrong_user"
  | "wrong_identity"
  | "bad_signature"
  | "bad_succession"
  | "homes_shrank"
  | "enc_kid_mismatch"
  | "identity_rollback"
  | "identity_fork"
  | "member_stmt_rollback"
  | "identity_superseded";

/**
 * An identity chain failed a check. Soft by design: callers keep the vault
 * unlocked and biometric enrolment intact, and only stop signing.
 */
export class IdentityKeyError extends Error {
  constructor(
    readonly code: IdentityErrorCode,
    message = `identity check failed: ${code}`,
  ) {
    super(message);
    this.name = "IdentityKeyError";
  }
}

// ── Helpers ───────────────────────────────────────────────────────

function isWellFormed(s: string): boolean {
  return !/[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/.test(s);
}

function requireId(name: string, value: unknown): asserts value is string {
  if (typeof value !== "string" || value === "" || !isWellFormed(value)) {
    throw new Error(`${name} must be a non-empty, well-formed string`);
  }
}

/**
 * Canonical base64url of a fixed length: the regex fixes the length, and the
 * round trip rejects spare trailing bits, which a decoder ignores. Without it a
 * signature (which no signature covers) could be re-spelled by anyone, changing
 * the statement's hash and so raising false forks.
 */
function canonicalB64(re: RegExp): { test(s: string): boolean } {
  return { test: (s) => re.test(s) && toBase64Url(fromBase64Url(s)) === s };
}
const B64U_32 = canonicalB64(/^[A-Za-z0-9_-]{43}$/);
const B64U_64 = canonicalB64(/^[A-Za-z0-9_-]{86}$/);
const KID = canonicalB64(/^[A-Za-z0-9_-]{22}$/);

async function sha256B64u(bytes: Uint8Array): Promise<string> {
  return toBase64Url(
    new Uint8Array(await crypto.subtle.digest("SHA-256", toBuffer(bytes))),
  );
}

/** base64url(SHA-256(JCS(stmt))): the `prev` value of the next statement. */
export async function idStatementHash(stmt: IdStatement): Promise<string> {
  return sha256B64u(utf8(jcs(stmt)));
}

function signingBytes(stmt: IdStatement): Uint8Array {
  return utf8(jcs({ ...stmt, sig: null }));
}

function successionBytes(userId: string, toIdPub: string): Uint8Array {
  return utf8(jcs({ v: "succ1", userId, toIdPub }));
}

function fail(code: IdentityErrorCode, detail?: string): never {
  throw new IdentityKeyError(
    code,
    detail ? `identity check failed: ${code} (${detail})` : undefined,
  );
}

function checkHomes(homes: unknown): string[] {
  if (!Array.isArray(homes)) fail("malformed", "homes");
  if (homes.some((h) => typeof h !== "string" || !B64U_32.test(h))) {
    fail("malformed", "homes entry");
  }
  if (new Set(homes).size !== homes.length) fail("malformed", "duplicate home");
  return homes as string[];
}

const STMT_KEYS = new Set([
  "v", "seq", "prev", "userId", "idPub", "encKid", "homes", "succession", "leakedPredecessor", "at", "sig",
]);

/** Shape check of a statement that came from storage. Signatures are checked elsewhere. */
function parseStatement(raw: unknown): IdStatement {
  if (typeof raw !== "object" || raw === null || Array.isArray(raw)) fail("malformed");
  const s = raw as Record<string, unknown>;
  for (const k of Object.keys(s)) {
    if (!STMT_KEYS.has(k) || s[k] === undefined) fail("malformed", `key ${k}`);
  }
  if (s.v !== ID_STMT_VERSION) fail("malformed", "v");
  if (!Number.isSafeInteger(s.seq) || (s.seq as number) < 0) fail("malformed", "seq");
  if (s.prev !== null && (typeof s.prev !== "string" || !B64U_32.test(s.prev))) {
    fail("malformed", "prev");
  }
  if (typeof s.userId !== "string" || s.userId === "" || !isWellFormed(s.userId)) {
    fail("malformed", "userId");
  }
  if (typeof s.idPub !== "string" || !B64U_32.test(s.idPub)) fail("malformed", "idPub");
  if (typeof s.encKid !== "string" || !KID.test(s.encKid)) fail("malformed", "encKid");
  checkHomes(s.homes);
  if (s.succession !== undefined) {
    const su = s.succession as Record<string, unknown> | null;
    if (
      typeof su !== "object" ||
      su === null ||
      Object.keys(su).length !== 2 ||
      typeof su.fromIdPub !== "string" ||
      !B64U_32.test(su.fromIdPub) ||
      typeof su.sig !== "string" ||
      !B64U_64.test(su.sig)
    ) {
      fail("malformed", "succession");
    }
  }
  if (s.leakedPredecessor !== undefined) {
    if (typeof s.leakedPredecessor !== "string" || !B64U_32.test(s.leakedPredecessor)) {
      fail("malformed", "leakedPredecessor");
    }
    if (s.succession !== undefined) fail("malformed", "leakedPredecessor with succession");
  }
  if (typeof s.at !== "string" || s.at === "" || s.at.length > 64 || !isWellFormed(s.at)) {
    fail("malformed", "at");
  }
  if (typeof s.sig !== "string" || !B64U_64.test(s.sig)) fail("malformed", "sig");
  return s as unknown as IdStatement;
}

// ── Identity key ──────────────────────────────────────────────────

/**
 * Derive the user's identity key from the vault key. Deterministic: the same
 * vault key and userId always give the same identity, so a server that strips
 * the stored chain cannot get a new identity minted.
 *
 * The vault key must be extractable (decryptVaultKey and recovery import it
 * so). Its raw bytes and the seed pass through JS memory during derivation and
 * are zeroed afterwards (the engine may keep internal copies). With the noble
 * provider the seed stays in JS memory for the life of the key.
 */
export async function deriveIdentityKey(
  vaultKey: CryptoKey,
  userId: string,
  provider: Ed25519Provider,
): Promise<IdentityKey> {
  requireId("userId", userId);
  const raw = new Uint8Array(await crypto.subtle.exportKey("raw", vaultKey));
  let seed: Uint8Array | undefined;
  try {
    const base = await crypto.subtle.importKey("raw", raw, "HKDF", false, [
      "deriveBits",
    ]);
    seed = new Uint8Array(
      await crypto.subtle.deriveBits(
        {
          name: "HKDF",
          hash: "SHA-256",
          salt: toBuffer(utf8(userId)),
          info: toBuffer(utf8(ID_INFO)),
        },
        base,
        256,
      ),
    );
    const handle = await provider.fromSeed(seed);
    const publicKey = new Uint8Array(handle.publicKey);
    if (publicKey.length !== 32) throw new Error("provider returned a bad public key");
    return Object.freeze({
      userId,
      publicKey,
      idPub: toBase64Url(publicKey),
      idFp: await sha256B64u(publicKey),
      sign: (message: Uint8Array) => handle.sign(message),
    });
  } finally {
    raw.fill(0);
    seed?.fill(0);
  }
}

/** idFp of a base64url Ed25519 public key: base64url(SHA-256(raw 32 bytes)). */
export async function identityFingerprint(idPub: string): Promise<string> {
  if (typeof idPub !== "string" || !B64U_32.test(idPub)) {
    throw new Error("idPub must be a base64url 32-byte key");
  }
  return sha256B64u(fromBase64Url(idPub));
}

/**
 * The commitment a user's chain lists for a home workspace:
 * base64url(SHA-256("home1|" + userId + "|" + wsId)).
 */
export async function homeCommitment(userId: string, wsId: string): Promise<string> {
  requireId("userId", userId);
  requireId("wsId", wsId);
  return sha256B64u(utf8(`home1|${userId}|${wsId}`));
}

// ── Statements ────────────────────────────────────────────────────

/** Sign the re-key link from `previous` (the old identity) to `toIdPub`. */
export async function signSuccession(
  previous: IdentityKey,
  toIdPub: string,
): Promise<IdSuccession> {
  if (typeof toIdPub !== "string" || !B64U_32.test(toIdPub)) {
    throw new Error("toIdPub must be a base64url 32-byte key");
  }
  if (toIdPub === previous.idPub) throw new Error("succession to the same identity");
  const sig = await previous.sign(successionBytes(previous.userId, toIdPub));
  return { fromIdPub: previous.idPub, sig: toBase64Url(sig) };
}

export interface CreateIdStatementInput {
  /**
   * The chain's head as returned by verifyIdentity (it is not re-verified
   * here), or null for stmt0.
   */
  prev: IdStatement | null;
  /** kid of the user's RSA encryption key (computeKidForKey). */
  encKid: string;
  /** Must contain every home of `prev`. */
  homes: string[];
  /** stmt0 after a re-key only (signSuccession). */
  succession?: IdSuccession;
  /** stmt0 after a re-key caused by a leaked phrase: the idFp of the replaced identity. Not with `succession`. */
  leakedPredecessor?: string;
  /** Defaults to now. */
  at?: string;
}

/** Create and sign the next statement of `identity`'s own chain. */
export async function createIdStatement(
  identity: IdentityKey,
  input: CreateIdStatementInput,
): Promise<IdStatement> {
  const { prev, encKid, succession } = input;
  if (typeof encKid !== "string" || !KID.test(encKid)) fail("malformed", "encKid");
  const homes = [...checkHomes(input.homes)];
  let seq = 0;
  let prevHash: string | null = null;
  if (prev !== null) {
    const p = parseStatement(prev);
    if (p.userId !== identity.userId) fail("wrong_user");
    if (p.idPub !== identity.idPub) fail("wrong_identity");
    if (succession !== undefined) fail("malformed", "succession after seq 0");
    if (p.homes.some((h) => !homes.includes(h))) fail("homes_shrank");
    seq = p.seq + 1;
    prevHash = await idStatementHash(p);
  }
  if (seq >= ID_CHAIN_MAX) fail("too_long");
  if (input.leakedPredecessor !== undefined) {
    if (succession !== undefined) fail("malformed", "leakedPredecessor with succession");
    if (input.leakedPredecessor === identity.idFp) fail("malformed", "leakedPredecessor is this identity");
  }
  if (succession !== undefined && succession.fromIdPub === identity.idPub) {
    fail("bad_succession", "succession from the same identity");
  }
  // A chain that names a leaked predecessor repeats it in every statement; one that does not never gains it.
  const inherited = prev !== null ? prev.leakedPredecessor : undefined;
  if (prev !== null && input.leakedPredecessor !== inherited) {
    if (input.leakedPredecessor !== undefined || inherited === undefined) {
      fail("malformed", "leakedPredecessor differs from the chain's");
    }
  }
  const leakedPredecessor = input.leakedPredecessor ?? inherited;
  const stmt: IdStatement = {
    v: ID_STMT_VERSION,
    seq,
    prev: prevHash,
    userId: identity.userId,
    idPub: identity.idPub,
    encKid,
    homes,
    ...(succession !== undefined
      ? { succession: { fromIdPub: succession.fromIdPub, sig: succession.sig } }
      : {}),
    ...(leakedPredecessor !== undefined ? { leakedPredecessor } : {}),
    at: input.at ?? new Date().toISOString(),
    sig: "",
  };
  parseStatement({ ...stmt, sig: "A".repeat(86) });
  stmt.sig = toBase64Url(await identity.sign(signingBytes(stmt)));
  return stmt;
}

// ── Verification ──────────────────────────────────────────────────

export interface VerifyIdentityOptions {
  /** The identity derived at this unlock (deriveIdentityKey). */
  identity: IdentityKey;
  /** kid of the RSA key this unlock decrypted. The last statement must name it. */
  encKid: string;
  provider: Ed25519Provider;
  /** This user's own pin, from the device or the sealed pins, if any. */
  pinned?: IdentityPin | null;
}

/** A device's pin of its own chain: the identity and the head it last verified. */
export interface IdentityPin {
  idFp: string;
  stmtSeq: number;
  /** idStatementHash of the statement at `stmtSeq`. */
  headHash: string;
}

export type IdentityVerification =
  /** No chain is stored: post stmt0 with `homes: []`. */
  | { state: "absent" }
  | {
      state: "verified";
      head: IdStatement;
      idFp: string;
      /** seq of the last statement: pin it with `headHash`. */
      stmtSeq: number;
      /** idStatementHash(head). */
      headHash: string;
      homes: string[];
      /** The identity this one succeeded at a re-key, when stmt0 links one. */
      succeededFrom: { idPub: string; idFp: string } | null;
      /** idFp named by stmt0's `leakedPredecessor` (a leaked-phrase re-key), else null. */
      leakedPredecessor: string | null;
    };

/**
 * Check the stored identity chain against the identity derived from the vault
 * key: every statement is signed by it and names it, seqs and `prev` hashes are
 * contiguous from 0, `homes` never loses an entry, a `succession` (stmt0 only)
 * is signed by the identity it names, and the last statement's encKid is the
 * unlocked key's kid.
 *
 * `pinned` with the same idFp: a chain shorter than the pinned stmtSeq, or no
 * chain at all, is `identity_rollback`; a statement at the pinned seq whose
 * hash is not the pinned `headHash` (another version of that statement, as two
 * devices appending at once can produce) is `identity_fork`. A pin for a
 * different idFp (a re-key,
 * or a rollback to an older vault key) is the caller's call: compare it with
 * `succeededFrom`.
 *
 * Throws IdentityKeyError. Never touches the vault itself.
 */
export async function verifyIdentity(
  chain: unknown,
  opts: VerifyIdentityOptions,
): Promise<IdentityVerification> {
  const { identity, encKid, provider, pinned } = opts;
  if (
    pinned != null &&
    (typeof pinned.idFp !== "string" ||
      !B64U_32.test(pinned.idFp) ||
      !Number.isSafeInteger(pinned.stmtSeq) ||
      pinned.stmtSeq < 0 ||
      typeof pinned.headHash !== "string" ||
      !B64U_32.test(pinned.headHash))
  ) {
    fail("malformed", "pinned");
  }
  const samePin = pinned != null && pinned.idFp === identity.idFp;
  if (chain === undefined || chain === null || (Array.isArray(chain) && chain.length === 0)) {
    if (samePin) fail("identity_rollback", "chain missing");
    return { state: "absent" };
  }
  if (!Array.isArray(chain)) fail("malformed", "chain");
  if (chain.length > ID_CHAIN_MAX) fail("too_long");

  const stmts = chain.map(parseStatement);
  let succeededFrom: { idPub: string; idFp: string } | null = null;
  for (let i = 0; i < stmts.length; i++) {
    const s = stmts[i]!;
    if (s.userId !== identity.userId) fail("wrong_user", `seq ${i}`);
    if (s.idPub !== identity.idPub) fail("wrong_identity", `seq ${i}`);
    if (!(await provider.verify(identity.publicKey, signingBytes(s), fromBase64Url(s.sig)))) {
      fail("bad_signature", `seq ${i}`);
    }
    if (s.seq !== i) fail("not_contiguous", `seq ${s.seq} at ${i}`);
    if (i === 0) {
      if (s.prev !== null) fail("not_contiguous", "stmt0 prev");
      if (s.succession) {
        const from = s.succession.fromIdPub;
        if (from === s.idPub) fail("bad_succession", "same identity");
        const ok = await provider.verify(
          fromBase64Url(from),
          successionBytes(s.userId, s.idPub),
          fromBase64Url(s.succession.sig),
        );
        if (!ok) fail("bad_succession");
        succeededFrom = { idPub: from, idFp: await identityFingerprint(from) };
      }
    } else {
      const p = stmts[i - 1]!;
      if (s.prev !== (await idStatementHash(p))) fail("not_contiguous", `prev at ${i}`);
      if (s.succession) fail("bad_succession", "succession after seq 0");
      if (s.leakedPredecessor !== stmts[0]!.leakedPredecessor) {
        fail("malformed", `leakedPredecessor differs from stmt0 at ${i}`);
      }
      if (p.homes.some((h) => !s.homes.includes(h))) fail("homes_shrank", `seq ${i}`);
    }
  }

  const head = stmts[stmts.length - 1]!;
  if (head.encKid !== encKid) fail("enc_kid_mismatch");
  if (samePin) {
    if (head.seq < pinned!.stmtSeq) {
      fail("identity_rollback", `head ${head.seq} < pinned ${pinned!.stmtSeq}`);
    }
    if ((await idStatementHash(stmts[pinned!.stmtSeq]!)) !== pinned!.headHash) {
      fail("identity_fork", `seq ${pinned!.stmtSeq}`);
    }
  }
  return {
    state: "verified",
    head,
    idFp: identity.idFp,
    stmtSeq: head.seq,
    headHash: await idStatementHash(head),
    homes: [...head.homes],
    succeededFrom,
    leakedPredecessor: head.leakedPredecessor ?? null,
  };
}

// ── Another member's statement ────────────────────────────────────

/** A device's pin of another member's identity. */
export interface MemberIdentityPin {
  idFp: string;
  /** seq of the last statement of that member's chain this device saw. */
  stmtSeq: number;
  /** idStatementHash of that statement, when the device kept it. */
  headHash?: string;
}

export interface VerifyMemberStatementOptions {
  /** The member the statement must belong to. */
  userId: string;
  /** kid of the encryption public key the server returned with the statement. */
  encKid: string;
  provider: Ed25519Provider;
  pinned?: MemberIdentityPin | null;
  /**
   * idFps this device knows were superseded (the sealed pins' `superseded`).
   * A statement of one of them is refused outright, so a server cannot offer
   * an old identity, whose key may be known to an attacker after a leaked
   * phrase, as a "changed" key one tap would accept.
   */
  superseded?: readonly string[];
}

export type MemberIdentityChange =
  /** Same identity as the pin (seq did not go back). */
  | "none"
  /** No pin yet: the caller shows the first-contact chip and pins it. */
  | "first_contact"
  /** A different identity whose stmt0 `succession` is signed by the pinned one. */
  | "succeeded"
  /** A different identity with no proof from the pinned one: blocked until accepted. */
  | "changed";

export interface MemberStatementVerification {
  idPub: string;
  idFp: string;
  stmtSeq: number;
  headHash: string;
  change: MemberIdentityChange;
  /**
   * The idFp this statement says it replaces after a leaked-phrase re-key, or
   * null. A claim by the new identity: it never turns `change` into
   * "succeeded"; a co-member who sees it still accepts the change explicitly.
   */
  leakedPredecessor: string | null;
}

/**
 * Check the head statement a server returns for another member (member-key v2):
 * well-formed, for `userId`, signed by the key it names, naming `encKid`. This
 * proves the server did not edit the statement; it does not prove the chain
 * behind it (only the head is given), which is why `change` is judged against
 * the caller's pin, not trusted on its own.
 *
 * With a pin for the same idFp, a lower `stmtSeq` is `member_stmt_rollback` (a
 * server replaying an older statement, for instance one with a different
 * encKid) and another version of the pinned statement is `identity_fork`.
 */
export async function verifyMemberStatement(
  stmt: unknown,
  opts: VerifyMemberStatementOptions,
): Promise<MemberStatementVerification> {
  const { userId, encKid, provider, pinned } = opts;
  requireId("userId", userId);
  if (typeof encKid !== "string" || !KID.test(encKid)) fail("malformed", "encKid");
  if (
    pinned != null &&
    (typeof pinned.idFp !== "string" ||
      !B64U_32.test(pinned.idFp) ||
      !Number.isSafeInteger(pinned.stmtSeq) ||
      pinned.stmtSeq < 0 ||
      (pinned.headHash !== undefined &&
        (typeof pinned.headHash !== "string" || !B64U_32.test(pinned.headHash))))
  ) {
    fail("malformed", "pinned");
  }
  const s = parseStatement(stmt);
  if (s.userId !== userId) fail("wrong_user");
  if (opts.superseded?.includes(await identityFingerprint(s.idPub))) fail("identity_superseded");
  if (!(await provider.verify(fromBase64Url(s.idPub), signingBytes(s), fromBase64Url(s.sig)))) {
    fail("bad_signature");
  }
  if (s.encKid !== encKid) fail("enc_kid_mismatch");
  const idFp = await identityFingerprint(s.idPub);
  let succeededFromPin = false;
  if (s.succession) {
    if (s.seq !== 0) fail("bad_succession", "succession after seq 0");
    if (s.succession.fromIdPub === s.idPub) fail("bad_succession", "same identity");
    const ok = await provider.verify(
      fromBase64Url(s.succession.fromIdPub),
      successionBytes(s.userId, s.idPub),
      fromBase64Url(s.succession.sig),
    );
    if (!ok) fail("bad_succession");
    succeededFromPin =
      pinned != null && (await identityFingerprint(s.succession.fromIdPub)) === pinned.idFp;
  }
  const headHash = await idStatementHash(s);
  let change: MemberIdentityChange;
  if (pinned == null) {
    change = "first_contact";
  } else if (pinned.idFp === idFp) {
    if (s.seq < pinned.stmtSeq) fail("member_stmt_rollback", `${s.seq} < ${pinned.stmtSeq}`);
    if (s.seq === pinned.stmtSeq && pinned.headHash !== undefined && pinned.headHash !== headHash) {
      fail("identity_fork", `seq ${s.seq}`);
    }
    change = "none";
  } else {
    change = succeededFromPin ? "succeeded" : "changed";
  }
  return {
    idPub: s.idPub,
    idFp,
    stmtSeq: s.seq,
    headHash,
    change,
    leakedPredecessor: s.leakedPredecessor ?? null,
  };
}
