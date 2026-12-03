import { fromBase64Url, toBuffer } from "../vault/encoding.js";

const crypto = globalThis.crypto;

/** A private Ed25519 key held for signing; the seed itself is not exposed. */
export interface Ed25519KeyHandle {
  /** Raw 32-byte public key. */
  readonly publicKey: Uint8Array;
  /** Sign `message` (pure Ed25519, RFC 8032). Returns the 64-byte signature. */
  sign(message: Uint8Array): Promise<Uint8Array>;
}

/**
 * The Ed25519 implementation the identity functions use. Injected so this
 * package stays free of a curve dependency: use `webCryptoEd25519` where the
 * engine supports Ed25519 (`hasWebCryptoEd25519()`), otherwise wrap
 * `@noble/curves` with `ed25519FromNoble`.
 *
 * `fromSeed` must copy the seed if it keeps it: the caller zeroes its buffer
 * as soon as the promise resolves.
 */
export interface Ed25519Provider {
  fromSeed(seed: Uint8Array): Promise<Ed25519KeyHandle>;
  /** Strict RFC 8032 verification. Returns false (never throws) on any failure. */
  verify(
    publicKey: Uint8Array,
    message: Uint8Array,
    signature: Uint8Array,
  ): Promise<boolean>;
}

/** DER prefix of a PKCS8 Ed25519 private key; the 32-byte seed follows. */
const PKCS8_PREFIX = new Uint8Array([
  0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70,
  0x04, 0x22, 0x04, 0x20,
]);

const ED25519 = { name: "Ed25519" } as const;

function requireSeed(seed: Uint8Array): void {
  if (!(seed instanceof Uint8Array) || seed.length !== 32) {
    throw new Error("Ed25519 seed must be 32 bytes");
  }
}

/**
 * WebCrypto Ed25519. The private key is held as a non-extractable CryptoKey;
 * the seed is in JS memory only while it is imported.
 */
export const webCryptoEd25519: Ed25519Provider = {
  async fromSeed(seed) {
    requireSeed(seed);
    const pkcs8 = new Uint8Array(PKCS8_PREFIX.length + 32);
    pkcs8.set(PKCS8_PREFIX);
    pkcs8.set(seed, PKCS8_PREFIX.length);
    try {
      // Extractable only to read the public half (JWK x), then dropped.
      const tmp = await crypto.subtle.importKey(
        "pkcs8",
        toBuffer(pkcs8),
        ED25519,
        true,
        ["sign"],
      );
      const { x } = await crypto.subtle.exportKey("jwk", tmp);
      if (!x) throw new Error("Ed25519 key has no public part");
      const key = await crypto.subtle.importKey(
        "pkcs8",
        toBuffer(pkcs8),
        ED25519,
        false,
        ["sign"],
      );
      return {
        publicKey: fromBase64Url(x),
        sign: async (message) =>
          new Uint8Array(
            await crypto.subtle.sign(ED25519, key, toBuffer(message)),
          ),
      };
    } finally {
      pkcs8.fill(0);
    }
  },
  async verify(publicKey, message, signature) {
    if (publicKey.length !== 32 || signature.length !== 64) return false;
    try {
      const key = await crypto.subtle.importKey(
        "raw",
        toBuffer(publicKey),
        ED25519,
        false,
        ["verify"],
      );
      return await crypto.subtle.verify(
        ED25519,
        key,
        toBuffer(signature),
        toBuffer(message),
      );
    } catch {
      return false;
    }
  },
};

/** True when this engine's WebCrypto can sign and verify Ed25519. */
export async function hasWebCryptoEd25519(): Promise<boolean> {
  try {
    const seed = new Uint8Array(32);
    const handle = await webCryptoEd25519.fromSeed(seed);
    const msg = new Uint8Array([1]);
    return await webCryptoEd25519.verify(
      handle.publicKey,
      msg,
      await handle.sign(msg),
    );
  } catch {
    return false;
  }
}

/** The part of `@noble/curves/ed25519`'s `ed25519` export this adapter uses. */
export interface NobleEd25519Like {
  getPublicKey(secretKey: Uint8Array): Uint8Array;
  sign(message: Uint8Array, secretKey: Uint8Array): Uint8Array;
  verify(
    signature: Uint8Array,
    message: Uint8Array,
    publicKey: Uint8Array,
    options?: { zip215?: boolean },
  ): boolean;
}

/**
 * Wrap `@noble/curves`' `ed25519` as a provider, for engines without WebCrypto
 * Ed25519. The seed stays in JS memory for the life of the handle.
 *
 * Verification runs with `zip215: false` (strict RFC 8032), the rule WebCrypto
 * engines apply, so every device accepts the same signatures.
 */
export function ed25519FromNoble(ed: NobleEd25519Like): Ed25519Provider {
  return {
    async fromSeed(seed) {
      requireSeed(seed);
      const own = seed.slice();
      return {
        publicKey: ed.getPublicKey(own),
        sign: async (message) => ed.sign(message, own),
      };
    },
    async verify(publicKey, message, signature) {
      if (publicKey.length !== 32 || signature.length !== 64) return false;
      try {
        return ed.verify(signature, message, publicKey, { zip215: false });
      } catch {
        return false;
      }
    },
  };
}
