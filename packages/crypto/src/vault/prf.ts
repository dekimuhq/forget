import { jcs } from "../identity/jcs.js";
import { fromBase64Url, toBase64Url, toBuffer } from "./encoding.js";

const subtle = globalThis.crypto.subtle;

/** Wire version of a PRF wrap. Bound into the key derivation and the AAD. */
export const PRF_WRAP_VERSION = 1;

/** HKDF info prefix; the credential-id hash is appended, so one passkey's KEK
 *  is never another's even for the same user and PRF value. */
export const PRF_KEK_INFO_PREFIX = "dekimu/prf-wrap/v1|";

const IV_BYTES = 12;
const PRF_BYTES = 32;

/**
 * What a PRF wrap is bound to. Every field enters both the HKDF (userId,
 * credIdHash) and the AAD (all three), so a wrap cannot be replayed under
 * another user, another passkey or another vault key identity.
 */
export interface PrfWrapContext {
  userId: string;
  /** Hash of the WebAuthn credential id (any stable string; never the id itself). */
  credIdHash: string;
  /** Kid of the vault identity the wrapped payload belongs to. */
  vaultKid: string;
}

/** A sealed payload. `iv` and `ct` are base64url. */
export interface PrfWrap {
  v: typeof PRF_WRAP_VERSION;
  iv: string;
  ct: string;
}

function checkContext(ctx: PrfWrapContext): void {
  for (const f of ["userId", "credIdHash", "vaultKid"] as const) {
    if (typeof ctx[f] !== "string" || ctx[f] === "") {
      throw new Error(`prf wrap context: ${f} must be a non-empty string`);
    }
  }
}

function aad(ctx: PrfWrapContext): ArrayBuffer {
  return toBuffer(
    new TextEncoder().encode(
      jcs({ v: PRF_WRAP_VERSION, userId: ctx.userId, credIdHash: ctx.credIdHash, vaultKid: ctx.vaultKid }),
    ),
  );
}

/**
 * KEK = HKDF-SHA-256(prf, salt = userId, info = "dekimu/prf-wrap/v1|" + credIdHash).
 * Non-extractable AES-256-GCM. `prf` is the 32-byte WebAuthn PRF output; any
 * other length is refused (a short value would be a silently weak key).
 */
export async function derivePrfKek(prf: Uint8Array, ctx: PrfWrapContext): Promise<CryptoKey> {
  checkContext(ctx);
  if (prf.length !== PRF_BYTES) throw new Error("prf output must be 32 bytes");
  const base = await subtle.importKey("raw", toBuffer(prf), "HKDF", false, ["deriveKey"]);
  return subtle.deriveKey(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt: new TextEncoder().encode(ctx.userId),
      info: new TextEncoder().encode(PRF_KEK_INFO_PREFIX + ctx.credIdHash),
    },
    base,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"],
  );
}

/**
 * Seal `payload` (the caller picks what a passkey unlock needs — see the vault
 * UX spec; this helper does not know or care) under a KEK derived from the PRF
 * output. Pure: no storage, no network, no WebAuthn.
 */
export async function wrapWithPrf(
  prf: Uint8Array,
  payload: Uint8Array,
  ctx: PrfWrapContext,
): Promise<PrfWrap> {
  const kek = await derivePrfKek(prf, ctx);
  const iv = globalThis.crypto.getRandomValues(new Uint8Array(IV_BYTES));
  const ct = await subtle.encrypt(
    { name: "AES-GCM", iv: toBuffer(iv), additionalData: aad(ctx) },
    kek,
    toBuffer(payload),
  );
  return { v: PRF_WRAP_VERSION, iv: toBase64Url(iv), ct: toBase64Url(new Uint8Array(ct)) };
}

/**
 * Open a PRF wrap. Throws (an `OperationError` from WebCrypto) when the PRF
 * value, the context or the bytes differ from what the wrap was sealed under;
 * an unknown version or malformed field throws before any decryption. A wrong
 * PRF value therefore costs only this wrap, never another factor.
 */
export async function unwrapWithPrf(
  prf: Uint8Array,
  wrap: PrfWrap,
  ctx: PrfWrapContext,
): Promise<Uint8Array> {
  if (wrap?.v !== PRF_WRAP_VERSION) throw new Error("unsupported prf wrap version");
  if (typeof wrap.iv !== "string" || typeof wrap.ct !== "string") throw new Error("malformed prf wrap");
  const iv = fromBase64Url(wrap.iv);
  if (iv.length !== IV_BYTES) throw new Error("malformed prf wrap");
  const kek = await derivePrfKek(prf, ctx);
  const pt = await subtle.decrypt(
    { name: "AES-GCM", iv: toBuffer(iv), additionalData: aad(ctx) },
    kek,
    toBuffer(fromBase64Url(wrap.ct)),
  );
  return new Uint8Array(pt);
}
