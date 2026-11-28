import { toBuffer, toBase64Url } from "./encoding.js";

const crypto = globalThis.crypto;

/** Version tag of the password-derivation scheme (`kdf.v`). */
export const KDF_VERSION_V2 = 2 as const;

/** HKDF `info` for the key the server may see (login proof). */
export const KDF_AUTH_INFO = "dekimu/auth/v2";

/** HKDF `info` for the key that unwraps the vault. It never leaves the device. */
export const KDF_VAULT_INFO = "dekimu/vault/v2";

/** Argon2id parameters. `m` is in KiB, as in RFC 9106. */
export interface KdfParams {
  m: number;
  t: number;
  p: number;
}

/** Default cost: 64 MiB, 3 passes, 1 lane (OWASP 2023 minimum class, about 0.5 to 1 s in a browser). */
export const KDF_PARAMS_V2: Readonly<KdfParams> = Object.freeze({
  m: 65_536,
  t: 3,
  p: 1,
});

/**
 * Bounds applied to any parameters that arrive from a server. A hostile server
 * could otherwise answer `prelogin` with a trivial cost and read the password
 * off the `authKey` it receives, or with an absurd one to freeze the tab.
 */
export const KDF_PARAM_BOUNDS = Object.freeze({
  mMin: 65_536,
  mMax: 262_144,
  tMin: 3,
  tMax: 10,
  pMin: 1,
  pMax: 4,
  saltMin: 16,
  saltMax: 64,
});

const DK_LEN = 32;

export class KdfParamsError extends Error {
  constructor(reason: string) {
    super(`kdf_params_rejected: ${reason}`);
    this.name = "KdfParamsError";
  }
}

/** Throws KdfParamsError unless the parameters are inside KDF_PARAM_BOUNDS. */
export function assertKdfParams(params: KdfParams, salt: Uint8Array): void {
  const b = KDF_PARAM_BOUNDS;
  const int = (n: unknown): n is number => typeof n === "number" && Number.isInteger(n);
  if (!int(params?.m) || params.m < b.mMin || params.m > b.mMax) throw new KdfParamsError("m");
  if (!int(params?.t) || params.t < b.tMin || params.t > b.tMax) throw new KdfParamsError("t");
  if (!int(params?.p) || params.p < b.pMin || params.p > b.pMax) throw new KdfParamsError("p");
  if (!(salt instanceof Uint8Array) || salt.length < b.saltMin || salt.length > b.saltMax) {
    throw new KdfParamsError("salt");
  }
}

export interface KdfSplit {
  /**
   * 32 bytes the client sends to id as the password proof. HKDF is one-way, so
   * it reveals nothing about `vaultMK`. Send it base64url-encoded
   * (kdfAuthKeyToString) and treat it as a password: never log it.
   */
  authKey: Uint8Array;
  /** Non-extractable AES-256-GCM wrap key for the vault key. Stays on the device. */
  vaultMK: CryptoKey;
}

/**
 * Argon2id + HKDF split (password to `authKey` and `vaultMK`).
 *
 *   K       = Argon2id(password, salt, m, t, p, 32 bytes)
 *   authKey = HKDF-SHA256(K, salt = "", info = "dekimu/auth/v2")
 *   vaultMK = HKDF-SHA256(K, salt = "", info = "dekimu/vault/v2")
 *
 * The password is hashed as its UTF-8 bytes with no normalisation, the same as
 * the PBKDF2 path, so a user typing the same string gets the same key. Params
 * and salt are validated against KDF_PARAM_BOUNDS before any work is done.
 */
export async function deriveKdfSplit(
  password: string,
  salt: Uint8Array,
  params: KdfParams = KDF_PARAMS_V2,
): Promise<KdfSplit> {
  assertKdfParams(params, salt);
  // Loaded on first use: the WASM stays out of every bundle that never logs in.
  const { argon2id } = await import("hash-wasm");
  const k = (await argon2id({
    password,
    salt,
    parallelism: params.p,
    iterations: params.t,
    memorySize: params.m,
    hashLength: DK_LEN,
    outputType: "binary",
  })) as Uint8Array;

  try {
    const ikm = await crypto.subtle.importKey("raw", toBuffer(k), "HKDF", false, [
      "deriveBits",
      "deriveKey",
    ]);
    const enc = new TextEncoder();
    const empty = new ArrayBuffer(0);
    const authBits = await crypto.subtle.deriveBits(
      { name: "HKDF", hash: "SHA-256", salt: empty, info: toBuffer(enc.encode(KDF_AUTH_INFO)) },
      ikm,
      DK_LEN * 8,
    );
    const vaultMK = await crypto.subtle.deriveKey(
      { name: "HKDF", hash: "SHA-256", salt: empty, info: toBuffer(enc.encode(KDF_VAULT_INFO)) },
      ikm,
      { name: "AES-GCM", length: 256 },
      false,
      ["wrapKey", "unwrapKey"],
    );
    return { authKey: new Uint8Array(authBits), vaultMK };
  } finally {
    k.fill(0);
  }
}

/** base64url (no padding) form of the authKey, for transport. */
export function kdfAuthKeyToString(authKey: Uint8Array): string {
  return toBase64Url(authKey);
}
