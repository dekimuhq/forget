import {
  BLOB_ALGS,
  IV_BYTES,
  RESERVED_HYBRID_ALG,
  RSA_ALGORITHM,
  VAULT_VERSION_V2,
  VAULT_VERSION_V3,
} from "./types.js";
import type {
  BlobAlg,
  BlobClass,
  BlobContext,
  BlobPurpose,
  DataKey,
  EncryptedContent,
  EncryptedContentV2,
  EncryptedContentV3,
  ExpectedBlobContext,
} from "./types.js";
import { toBase64Url, fromBase64Url, toBuffer } from "./encoding.js";
import {
  computeKidForKey,
  derivePublicKeyFromPrivate,
  VaultKeyMismatchError,
} from "./keypair.js";
import { decryptContent } from "./content.js";

const crypto = globalThis.crypto;

const PURPOSES: readonly BlobPurpose[] = ["field", "file", "backup", "share"];

/** HKDF `info` labels. Changing either one changes every derived key. */
export const WDK_INFO_PREFIX = "dekimu/wdk/v1|";
export const PDK_INFO = "dekimu/pdk/v1";
export const WMK_INFO_PREFIX = "dekimu/wmk/v1|";
/** Generation 2: derived from the independent random `wsk`, never from RSA. */
export const WDK_V2_INFO_PREFIX = "dekimu/wdk/v2|";
export const WMK_V2_INFO_PREFIX = "dekimu/wmk/v2|";
export const WSK_BYTES = 32;

/** Thrown when a blob's header does not match what the reader asked for. */
export class BlobContextError extends Error {
  constructor(
    readonly field: string,
    message = `blob context mismatch: ${field}`,
  ) {
    super(message);
    this.name = "BlobContextError";
  }
}

// ── Derived data keys ─────────────────────────────────────────────

async function hkdfAesKey(
  ikm: Uint8Array,
  salt: string,
  info: string,
): Promise<CryptoKey> {
  const enc = new TextEncoder();
  const base = await crypto.subtle.importKey(
    "raw",
    toBuffer(ikm),
    "HKDF",
    false,
    ["deriveKey"],
  );
  return crypto.subtle.deriveKey(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt: toBuffer(enc.encode(salt)),
      info: toBuffer(enc.encode(info)),
    },
    base,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"],
  );
}

function requireId(name: string, value: string): void {
  if (typeof value !== "string" || value === "" || !isWellFormed(value)) {
    throw new Error(`${name} must be a non-empty, well-formed string`);
  }
}

function bigFromB64u(s: string | undefined): bigint {
  if (!s) throw new VaultKeyMismatchError("RSA private key is missing a member");
  const bytes = fromBase64Url(s);
  let hex = "";
  for (const b of bytes) hex += b.toString(16).padStart(2, "0");
  return hex === "" ? 0n : BigInt("0x" + hex);
}

/**
 * Check that the private exponent `d` belongs to the public key (n, e).
 *
 * The workspace keys below are HKDF of `d`, while the kid covers only (n, e).
 * A PKCS8 with the real (n, e) and a chosen `d` would pass the kid check and
 * yield a key its author knows. An RSA round trip does not catch
 * this: WebCrypto decrypts with the CRT members (p, q, dp, dq, qi), so a key
 * carrying the real CRT members and a foreign `d` imports and round-trips
 * (verified on Node 26). Arithmetic does: a nontrivial p·q = n is a
 * factorization of n, which a party holding only the public key cannot
 * produce, and `d` must then agree with dp and dq, which must invert e.
 * Residual: `d` is fixed only mod lcm(p-1, q-1), so a holder of the real key
 * could hand out another valid exponent and split a member onto other derived
 * keys. That needs the factorization, i.e. the key itself.
 * Throws VaultKeyMismatchError.
 */
function assertRsaPrivateConsistent(jwk: JsonWebKey): void {
  if (jwk.kty !== "RSA" || jwk.oth !== undefined) {
    throw new VaultKeyMismatchError("workspace private key is not a two-prime RSA key");
  }
  const n = bigFromB64u(jwk.n);
  const e = bigFromB64u(jwk.e);
  const d = bigFromB64u(jwk.d);
  const p = bigFromB64u(jwk.p);
  const q = bigFromB64u(jwk.q);
  const dp = bigFromB64u(jwk.dp);
  const dq = bigFromB64u(jwk.dq);
  const qi = bigFromB64u(jwk.qi);
  const ok =
    p > 1n &&
    q > 1n &&
    p * q === n &&
    d > 0n &&
    d < n &&
    d % (p - 1n) === dp &&
    d % (q - 1n) === dq &&
    (e * dp) % (p - 1n) === 1n &&
    (e * dq) % (q - 1n) === 1n &&
    (qi * q) % p === 1n;
  if (!ok) {
    throw new VaultKeyMismatchError(
      "workspace private exponent does not match its public key",
    );
  }
}

/**
 * Read the secret every workspace-scoped key derives from: the JWK `d` of the
 * workspace private key, after checking the kid and that `d` belongs to it.
 * Imports a PKCS8 string only transiently (see deriveWorkspaceDataKey).
 */
async function workspaceSecret(
  privateKey: CryptoKey | string,
  wsId: string,
  kid: string,
): Promise<Uint8Array> {
  requireId("wsId", wsId);
  requireId("kid", kid);
  const key =
    typeof privateKey === "string"
      ? await crypto.subtle.importKey(
          "pkcs8",
          toBuffer(fromBase64Url(privateKey)),
          RSA_ALGORITHM,
          true,
          ["decrypt"],
        )
      : privateKey;
  if (!key.extractable) {
    throw new Error(
      "workspace private key is not extractable; pass its PKCS8 instead",
    );
  }
  const jwk = await crypto.subtle.exportKey("jwk", key);
  if (jwk.kty !== "RSA" || !jwk.d) {
    throw new Error("workspace private key is not an RSA private key");
  }
  const actualKid = await computeKidForKey(await derivePublicKeyFromPrivate(key));
  if (actualKid !== kid) {
    throw new Error("kid does not match the workspace private key");
  }
  assertRsaPrivateConsistent(jwk);
  return fromBase64Url(jwk.d);
}

/**
 * Derive the data key for a workspace scope:
 * HKDF-SHA256(ikm = JWK `d` of the workspace private key, salt = wsId,
 * info = "dekimu/wdk/v1|" + kid).
 *
 * `privateKey` is either an extractable RSA private key or the base64url PKCS8
 * a member holds right after unwrapping their grant. importPrivateKeyPkcs8
 * returns a non-extractable handle, so derive from the PKCS8 at that moment;
 * it is imported here only transiently. The kid is checked against the key so
 * a wrong pairing fails here rather than producing blobs nobody can open, and
 * `d` is checked against the public key (VaultKeyMismatchError), so a server
 * that knows only the public key cannot hand out a key whose `d` it chose.
 */
export async function deriveWorkspaceDataKey(
  privateKey: CryptoKey | string,
  wsId: string,
  kid: string,
): Promise<DataKey> {
  const d = await workspaceSecret(privateKey, wsId, kid);
  return {
    scope: `ws:${wsId}`,
    kid,
    key: await hkdfAesKey(d, wsId, WDK_INFO_PREFIX + kid),
  };
}

/** A workspace MAC key (wmk): one per workspace key (kid). */
export interface WorkspaceMacKey {
  wsId: string;
  kid: string;
  /** Non-extractable HMAC-SHA-256 key, usages sign + verify. */
  key: CryptoKey;
}

/**
 * Derive the workspace MAC key for a workspace key:
 * HKDF-SHA256(ikm = JWK `d` of the workspace private key, salt = wsId,
 * info = "dekimu/wmk/v1|" + kid) → HMAC-SHA-256.
 *
 * Only a holder of the workspace private key can compute it, so a MAC under it
 * proves possession to other holders without revealing the key. Same inputs
 * and the same kid and `d` checks as deriveWorkspaceDataKey.
 */
export async function deriveWorkspaceMacKey(
  privateKey: CryptoKey | string,
  wsId: string,
  kid: string,
): Promise<WorkspaceMacKey> {
  const d = await workspaceSecret(privateKey, wsId, kid);
  const enc = new TextEncoder();
  const base = await crypto.subtle.importKey("raw", toBuffer(d), "HKDF", false, [
    "deriveKey",
  ]);
  const key = await crypto.subtle.deriveKey(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt: toBuffer(enc.encode(wsId)),
      info: toBuffer(enc.encode(WMK_INFO_PREFIX + kid)),
    },
    base,
    { name: "HMAC", hash: "SHA-256", length: 256 },
    false,
    ["sign", "verify"],
  );
  return { wsId, kid, key };
}

/**
 * Derive the data key for a personal scope:
 * HKDF-SHA256(ikm = raw vault key, salt = userId, info = "dekimu/pdk/v1").
 * The vault key must be extractable (decryptVaultKey and recovery import it so).
 */
export async function derivePersonalDataKey(
  vaultKey: CryptoKey,
  userId: string,
  opts: { gen: 2 },
): Promise<DataKey & { gen: 2 }>;
export async function derivePersonalDataKey(
  vaultKey: CryptoKey,
  userId: string,
): Promise<DataKey>;
export async function derivePersonalDataKey(
  vaultKey: CryptoKey,
  userId: string,
  opts?: { gen?: 2 },
): Promise<DataKey> {
  requireId("userId", userId);
  const raw = new Uint8Array(await crypto.subtle.exportKey("raw", vaultKey));
  return {
    ...(opts?.gen === 2 ? { gen: 2 as const } : {}),
    scope: `u:${userId}`,
    key: await hkdfAesKey(raw, userId, PDK_INFO),
  };
}

// ── Generation 2: workspace keys from an independent secret ──────

/**
 * A fresh workspace secret (`wsk`): 32 random bytes minted with each workspace
 * key epoch and carried inside the member wrap beside the RSA private key.
 *
 * Why it exists: a data key derived from the RSA private exponent `d` is only
 * as strong as RSA. The public key is public, so anyone able to factor it
 * recovers `d`, derives the key and opens every member blob using ciphertext the
 * server already holds. `wsk` has no mathematical link to the RSA key, so that
 * attack gets nothing; RSA then protects only the wraps and inbound blobs.
 */
export function generateWorkspaceSecret(): Uint8Array {
  return crypto.getRandomValues(new Uint8Array(WSK_BYTES));
}

function requireWsk(wsk: Uint8Array): void {
  if (!(wsk instanceof Uint8Array) || wsk.length !== WSK_BYTES) {
    throw new Error(`wsk must be ${WSK_BYTES} bytes`);
  }
}

/** What a member holds after unwrapping a generation-2 workspace wrap. */
export interface WorkspaceKeyMaterial {
  /** The workspace RSA private key (extractable) or its base64url PKCS8. */
  priv: CryptoKey | string;
  wsk: Uint8Array;
}

/**
 * The wrap is RSA-OAEP to the member's public key, which the server knows and
 * OAEP is unauthenticated, so the server can mint a wrap with a `wsk` it chose.
 * What it cannot do is put the real workspace private key in it. So the
 * derivation takes the whole payload and runs the same checks as generation 1
 * (kid matches the pinned key, `d` belongs to the public key) on `priv`
 * before `wsk` is used. A wrap that fails them never yields a key.
 */
async function checkWorkspaceMaterial(
  m: WorkspaceKeyMaterial,
  wsId: string,
  kid: string,
): Promise<void> {
  requireWsk(m.wsk);
  await workspaceSecret(m.priv, wsId, kid);
}

/** HKDF(wsk, wsId, "dekimu/wdk/v2|" + kid). No checks: callers authenticate `wsk` first. Not exported from the package. */
export async function wdkV2(wsk: Uint8Array, wsId: string, kid: string): Promise<DataKey & { gen: 2 }> {
  return {
    gen: 2,
    scope: `ws:${wsId}`,
    kid,
    key: await hkdfAesKey(wsk, wsId, WDK_V2_INFO_PREFIX + kid),
  };
}

/** HKDF(wsk, wsId, "dekimu/wmk/v2|" + kid) → HMAC-SHA-256. Same contract as wdkV2. */
export async function wmkV2(wsk: Uint8Array, wsId: string, kid: string): Promise<WorkspaceMacKey> {
  const enc = new TextEncoder();
  const base = await crypto.subtle.importKey("raw", toBuffer(wsk), "HKDF", false, [
    "deriveKey",
  ]);
  const key = await crypto.subtle.deriveKey(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt: toBuffer(enc.encode(wsId)),
      info: toBuffer(enc.encode(WMK_V2_INFO_PREFIX + kid)),
    },
    base,
    { name: "HMAC", hash: "SHA-256", length: 256 },
    false,
    ["sign", "verify"],
  );
  return { wsId, kid, key };
}

/**
 * Generation-2 workspace data key:
 * HKDF-SHA256(ikm = wsk, salt = wsId, info = "dekimu/wdk/v2|" + kid).
 * Writes `zkv3`. `wsk` has no link to RSA, but it travels in a wrap anyone with
 * the public key can forge, so `priv` is checked here (see
 * checkWorkspaceMaterial). Throws if it fails.
 */
export async function deriveWorkspaceDataKeyV2(
  material: WorkspaceKeyMaterial,
  wsId: string,
  kid: string,
): Promise<DataKey & { gen: 2 }> {
  await checkWorkspaceMaterial(material, wsId, kid);
  return wdkV2(material.wsk, wsId, kid);
}

/** Generation-2 workspace MAC key: HKDF(wsk, wsId, "dekimu/wmk/v2|" + kid) → HMAC-SHA-256. Same checks as deriveWorkspaceDataKeyV2. */
export async function deriveWorkspaceMacKeyV2(
  material: WorkspaceKeyMaterial,
  wsId: string,
  kid: string,
): Promise<WorkspaceMacKey> {
  await checkWorkspaceMaterial(material, wsId, kid);
  return wmkV2(material.wsk, wsId, kid);
}

// ── AAD ───────────────────────────────────────────────────────────

// Lone surrogates are not valid I-JSON and TextEncoder would map them to
// U+FFFD, so two different strings could share one AAD. Refuse them.
function isWellFormed(s: string): boolean {
  return !/[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/.test(s);
}

function checkContext(ctx: BlobContext): void {
  if (typeof ctx.scope !== "string" || !/^(ws|u):./s.test(ctx.scope)) {
    throw new BlobContextError("scope", "scope must be ws:<id> or u:<id>");
  }
  for (const f of ["scope", "kid", "coll", "rec", "field"] as const) {
    if (typeof ctx[f] !== "string" || !isWellFormed(ctx[f])) {
      throw new BlobContextError(f, `${f} must be a well-formed string`);
    }
  }
  if (ctx.kid === "") throw new BlobContextError("kid", "kid must be non-empty");
  for (const f of ["epoch", "ver"] as const) {
    if (!Number.isSafeInteger(ctx[f]) || ctx[f] < 0) {
      throw new BlobContextError(f, `${f} must be a non-negative safe integer`);
    }
  }
  if (!PURPOSES.includes(ctx.purpose)) {
    throw new BlobContextError("purpose", "unknown purpose");
  }
}

/**
 * AAD = UTF-8(JCS({v, cls, scope, kid, epoch, purpose, coll, rec, field, ver})),
 * plus `alg` for zkv3 (pass `alg` to get the zkv3 AAD).
 *
 * The object is flat and holds only strings and non-negative safe integers, so
 * RFC 8785 reduces to: keys sorted by UTF-16 code units, JSON.stringify for
 * each string and integer, no whitespace. Exported for test vectors only.
 */
export function blobAad(
  cls: BlobClass,
  ctx: BlobContext,
  alg?: BlobAlg,
): Uint8Array {
  checkContext(ctx);
  const obj: Record<string, string | number> = {
    v: alg === undefined ? VAULT_VERSION_V2 : VAULT_VERSION_V3,
    cls,
    scope: ctx.scope,
    kid: ctx.kid,
    epoch: ctx.epoch,
    purpose: ctx.purpose,
    coll: ctx.coll,
    rec: ctx.rec,
    field: ctx.field,
    ver: ctx.ver,
    ...(alg === undefined ? {} : { alg }),
  };
  const body = Object.keys(obj)
    .sort()
    .map((k) => `${JSON.stringify(k)}:${JSON.stringify(obj[k])}`)
    .join(",");
  return new TextEncoder().encode(`{${body}}`);
}

function pickContext(ctx: BlobContext): BlobContext {
  const { scope, kid, epoch, purpose, coll, rec, field, ver } = ctx;
  return { scope, kid, epoch, purpose, coll, rec, field, ver };
}

// ── Encrypt ───────────────────────────────────────────────────────

function isDataKey(k: DataKey | CryptoKey): k is DataKey {
  return typeof (k as DataKey).scope === "string" && "key" in k;
}

/**
 * Encrypt into a `zkv2` envelope bound to `meta`.
 *
 * - A DataKey (from deriveWorkspaceDataKey / derivePersonalDataKey) writes
 *   `cls:"member"`: AES-256-GCM under the derived key. Only holders of the
 *   underlying secret can produce such a blob.
 * - An RSA public key writes `cls:"inbound"`: the hybrid format with AAD, for
 *   writers that hold only the public key. Confidential, not authenticated, and
 *   only allowed at `ver: 0`.
 */
export async function encryptBlob(
  plaintext: string,
  keyMaterial: DataKey & { gen: 2 },
  meta: BlobContext,
): Promise<EncryptedContentV3>;
export async function encryptBlob(
  plaintext: string,
  keyMaterial: CryptoKey,
  meta: BlobContext,
  opts: { v3: true },
): Promise<EncryptedContentV3>;
export async function encryptBlob(
  plaintext: string,
  keyMaterial: DataKey | CryptoKey,
  meta: BlobContext,
): Promise<EncryptedContentV2>;
export async function encryptBlob(
  plaintext: string,
  keyMaterial: DataKey | CryptoKey,
  meta: BlobContext,
  opts?: { v3?: boolean },
): Promise<EncryptedContentV2 | EncryptedContentV3> {
  const ctx = pickContext(meta);
  const iv = crypto.getRandomValues(new Uint8Array(IV_BYTES));
  const pt = new TextEncoder().encode(plaintext);

  if (isDataKey(keyMaterial)) {
    if (keyMaterial.scope !== ctx.scope) throw new BlobContextError("scope");
    if (keyMaterial.kid !== undefined && keyMaterial.kid !== ctx.kid) {
      throw new BlobContextError("kid");
    }
    const alg: BlobAlg | undefined = keyMaterial.gen === 2 ? "dk" : undefined;
    const aad = blobAad("member", ctx, alg);
    const ct = await crypto.subtle.encrypt(
      { name: "AES-GCM", iv: toBuffer(iv), additionalData: toBuffer(aad) },
      keyMaterial.key,
      toBuffer(pt),
    );
    const body = {
      cls: "member" as const,
      ...ctx,
      iv: toBase64Url(iv),
      data: toBase64Url(new Uint8Array(ct)),
    };
    return alg === undefined
      ? { v: VAULT_VERSION_V2, ...body }
      : { v: VAULT_VERSION_V3, alg, ...body };
  }

  if (ctx.ver !== 0) {
    throw new BlobContextError("ver", "inbound blobs are only allowed at ver 0");
  }
  if ((await computeKidForKey(keyMaterial)) !== ctx.kid) {
    throw new BlobContextError("kid", "kid does not match recipientPublicKey");
  }
  const inboundAlg: BlobAlg | undefined = opts?.v3 ? "rsa-oaep-4096" : undefined;
  const aad = blobAad("inbound", ctx, inboundAlg);
  const contentKey = await crypto.subtle.generateKey(
    { name: "AES-GCM", length: 256 },
    true,
    ["encrypt"],
  );
  const ct = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv: toBuffer(iv), additionalData: toBuffer(aad) },
    contentKey,
    toBuffer(pt),
  );
  const wrapped = await crypto.subtle.wrapKey("raw", contentKey, keyMaterial, {
    name: "RSA-OAEP",
  });
  const inboundBody = {
    cls: "inbound" as const,
    ...ctx,
    iv: toBase64Url(iv),
    data: toBase64Url(new Uint8Array(ct)),
    key: toBase64Url(new Uint8Array(wrapped)),
  };
  return inboundAlg === undefined
    ? { v: VAULT_VERSION_V2, ...inboundBody }
    : { v: VAULT_VERSION_V3, alg: inboundAlg, ...inboundBody };
}

// ── Decrypt ───────────────────────────────────────────────────────

export interface BlobKeys {
  /** Required to open `cls:"member"` blobs. */
  dataKey?: DataKey;
  /** RSA private key; required to open `cls:"inbound"` and `zkv1` blobs. */
  privateKey?: CryptoKey;
}

export interface DecryptedBlob {
  plaintext: string;
  /** `legacy` = a zkv1 blob; re-seal it as zkv2 when the record is next written. */
  cls: BlobClass | "legacy";
}

/**
 * Decrypt a `zkv2` (or, unless `expected.rejectV1`, a `zkv1`) blob.
 *
 * The AAD is built from `expected`, never from the blob. The blob's own header
 * is compared to `expected` first only to fail with a clear error; even
 * without that check a mismatched header could not pass the GCM tag.
 *
 * `inbound` blobs are accepted only when `expected.ver` is 0, so a writer that
 * holds just the public key cannot replace a later member version. The caller
 * should treat `cls:"inbound"` content as unauthenticated.
 */
export async function decryptBlob(
  enc: EncryptedContentV3 | EncryptedContentV2 | EncryptedContent,
  keys: BlobKeys,
  expected: ExpectedBlobContext,
): Promise<DecryptedBlob> {
  const ctx = pickContext(expected);
  checkContext(ctx);

  if (enc.v !== VAULT_VERSION_V2 && enc.v !== VAULT_VERSION_V3) {
    if (enc.v !== "zkv1") throw new BlobContextError("v", "unknown version");
    if (expected.rejectV1 || expected.rejectV2) {
      throw new BlobContextError("v", "zkv1 blob refused in a migrated scope");
    }
    if (!keys.privateKey) throw new Error("privateKey required for zkv1");
    return {
      plaintext: await decryptContent(enc, keys.privateKey),
      cls: "legacy",
    };
  }

  if (enc.v === VAULT_VERSION_V2 && expected.rejectV2) {
    throw new BlobContextError("v", "zkv2 blob refused in a zkv3 scope");
  }
  const cls = enc.cls;
  if (cls !== "member" && cls !== "inbound") {
    throw new BlobContextError("cls", "unknown cls");
  }
  for (const f of Object.keys(ctx) as (keyof BlobContext)[]) {
    if (enc[f] !== ctx[f]) throw new BlobContextError(f);
  }
  // zkv3 only: `alg` is authenticated and fails closed. Anything not listed,
  // including the reserved hybrid value, is refused rather than guessed at.
  let alg: BlobAlg | undefined;
  if (enc.v === VAULT_VERSION_V3) {
    const a: unknown = enc.alg;
    if (a === RESERVED_HYBRID_ALG) {
      throw new BlobContextError("alg", "hybrid post-quantum alg is reserved, not implemented");
    }
    if (typeof a !== "string" || !(BLOB_ALGS as readonly string[]).includes(a)) {
      throw new BlobContextError("alg", "unknown alg");
    }
    if ((cls === "member") !== (a === "dk")) {
      throw new BlobContextError("alg", "alg does not match cls");
    }
    alg = a as BlobAlg;
  }
  const aad = toBuffer(blobAad(cls, ctx, alg));
  const iv = fromBase64Url(enc.iv);
  if (iv.length !== IV_BYTES) throw new BlobContextError("iv", "bad iv length");
  const data = toBuffer(fromBase64Url(enc.data));

  let contentKey: CryptoKey;
  if (cls === "member") {
    if (enc.key !== undefined) {
      throw new BlobContextError("key", "member blob must not carry a key");
    }
    const dk = keys.dataKey;
    if (!dk) throw new Error("dataKey required for member blobs");
    if (dk.scope !== ctx.scope) throw new BlobContextError("scope");
    if (dk.kid !== undefined && dk.kid !== ctx.kid) {
      throw new BlobContextError("kid");
    }
    // A generation-1 key must not open zkv3 and a generation-2 key must not
    // open zkv2: the version tag decides which derivation applies.
    if ((dk.gen === 2) !== (enc.v === VAULT_VERSION_V3)) {
      throw new BlobContextError("v", "data key generation does not match blob version");
    }
    contentKey = dk.key;
  } else {
    if (ctx.ver !== 0) {
      throw new BlobContextError("ver", "inbound blobs are only accepted at ver 0");
    }
    if (typeof enc.key !== "string") {
      throw new BlobContextError("key", "inbound blob is missing its key");
    }
    if (!keys.privateKey) throw new Error("privateKey required for inbound blobs");
    contentKey = await crypto.subtle.unwrapKey(
      "raw",
      toBuffer(fromBase64Url(enc.key)),
      keys.privateKey,
      { name: "RSA-OAEP" },
      { name: "AES-GCM", length: 256 },
      false,
      ["decrypt"],
    );
  }

  const pt = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: toBuffer(iv), additionalData: aad },
    contentKey,
    data,
  );
  return { plaintext: new TextDecoder().decode(pt), cls };
}
