import { IV_BYTES, VAULT_VERSION } from "./types.js";
import type {
  EncryptedBlob,
  RecoveryPhrase,
  RetiredKey,
  VaultBundle,
} from "./types.js";
import {
  toBase64Url,
  fromBase64Url,
  toBuffer,
} from "./encoding.js";
import {
  generateVaultKey,
  exportVaultKeyRaw,
  importVaultKeyRaw,
} from "./derive.js";
import {
  generateKeypair,
  exportPublicKey,
  computeKid,
  computeKidForKey,
  encryptPrivateKey,
  decryptPrivateKey,
  encryptVaultKey,
  decryptVaultKey,
  verifyPublicKeyBinding,
} from "./keypair.js";
import { generateRecoveryPhrase } from "./recovery.js";
import { derivePersonalDataKey } from "./blob.js";
import type { DataKey } from "./types.js";
import { canonicalJson } from "./jcs.js";

const crypto = globalThis.crypto;

/** HKDF `info` for the key that wraps retired vault keys. */
export const RETIRED_WRAP_INFO = "dekimu/vault-retired-wrap/v1";
/** HKDF `info` for the key that MACs the retired keyring. */
export const RETIRED_MAC_INFO = "dekimu/vault-retired-mac/v1";
/** AAD prefix of a wrapped retired vault key: prefix + userId + "|" + kid. */
export const RETIRED_AAD_PREFIX = "dekimu/retired/v1|";
/** Most retired generations a bundle keeps. */
export const MAX_RETIRED = 1;
/** Cap when the newer re-key is itself a response to a leak. */
export const MAX_RETIRED_LEAKED = 2;

const MIN_SALT_BYTES = 16;

export type RetiredKeyringErrorCode =
  | "retired_missing"
  | "mac_missing"
  | "mac_invalid"
  | "malformed"
  | "duplicate_kid"
  | "kid_mismatch"
  | "unwrap_failed"
  | "private_key_invalid";

/** Thrown when a retired keyring is absent, truncated, tampered with or unreadable. */
export class RetiredKeyringError extends Error {
  constructor(
    readonly code: RetiredKeyringErrorCode,
    message = `retired keyring rejected: ${code}`,
  ) {
    super(message);
    this.name = "RetiredKeyringError";
  }
}

export type RekeyErrorCode =
  | "cap_exceeded"
  | "kid_reused"
  | "credential_unchanged"
  | "bad_input";

/** Thrown when a re-key is refused before anything is produced. */
export class RekeyError extends Error {
  constructor(
    readonly code: RekeyErrorCode,
    message = `vault re-key refused: ${code}`,
  ) {
    super(message);
    this.name = "RekeyError";
  }
}

function requireUserId(userId: string): void {
  if (typeof userId !== "string" || userId === "") {
    throw new RekeyError("bad_input", "userId must be a non-empty string");
  }
}

async function hkdfFromVaultKey<T>(
  vaultKey: CryptoKey,
  userId: string,
  info: string,
  derive: (base: CryptoKey, params: HkdfParams) => Promise<T>,
): Promise<T> {
  requireUserId(userId);
  const raw = await exportVaultKeyRaw(vaultKey);
  if (raw.length !== 32) throw new RekeyError("bad_input", "vault key must be 256 bits");
  try {
    const enc = new TextEncoder();
    const base = await crypto.subtle.importKey("raw", toBuffer(raw), "HKDF", false, [
      "deriveKey",
    ]);
    return await derive(base, {
      name: "HKDF",
      hash: "SHA-256",
      salt: toBuffer(enc.encode(userId)),
      info: toBuffer(enc.encode(info)),
    });
  } finally {
    raw.fill(0);
  }
}

/**
 * `kwrap` = HKDF-SHA256(ikm = raw vault key, salt = userId,
 * info = "dekimu/vault-retired-wrap/v1"). Non-extractable AES-256-GCM key that
 * wraps retired vault keys. The vault key itself is never used for this purpose.
 * The vault key must be extractable (every unlock path produces one that is).
 */
export function deriveRetiredWrapKey(
  vaultKey: CryptoKey,
  userId: string,
): Promise<CryptoKey> {
  return hkdfFromVaultKey(vaultKey, userId, RETIRED_WRAP_INFO, (base, params) =>
    crypto.subtle.deriveKey(params, base, { name: "AES-GCM", length: 256 }, false, [
      "encrypt",
      "decrypt",
    ]),
  );
}

/**
 * `kmac` = HKDF-SHA256(ikm = raw vault key, salt = userId,
 * info = "dekimu/vault-retired-mac/v1"). Non-extractable HMAC-SHA-256 key over
 * the retired keyring.
 */
export function deriveRetiredMacKey(
  vaultKey: CryptoKey,
  userId: string,
): Promise<CryptoKey> {
  return hkdfFromVaultKey(vaultKey, userId, RETIRED_MAC_INFO, (base, params) =>
    crypto.subtle.deriveKey(params, base, { name: "HMAC", hash: "SHA-256", length: 256 }, false, [
      "sign",
      "verify",
    ]),
  );
}

function retiredAad(userId: string, kid: string): Uint8Array {
  return new TextEncoder().encode(RETIRED_AAD_PREFIX + userId + "|" + kid);
}

async function wrapRetiredVaultKey(
  rawOldKey: Uint8Array,
  kwrap: CryptoKey,
  userId: string,
  kid: string,
): Promise<EncryptedBlob> {
  const iv = crypto.getRandomValues(new Uint8Array(IV_BYTES));
  const ct = await crypto.subtle.encrypt(
    {
      name: "AES-GCM",
      iv: toBuffer(iv),
      additionalData: toBuffer(retiredAad(userId, kid)),
    },
    kwrap,
    toBuffer(rawOldKey),
  );
  return { v: VAULT_VERSION, iv: toBase64Url(iv), data: toBase64Url(new Uint8Array(ct)) };
}

async function computeRetiredMac(retired: RetiredKey[], kmac: CryptoKey): Promise<string> {
  const msg = new TextEncoder().encode(canonicalJson(retired));
  const sig = await crypto.subtle.sign("HMAC", kmac, toBuffer(msg));
  return toBase64Url(new Uint8Array(sig));
}

async function verifyRetiredMac(
  retired: RetiredKey[],
  mac: string,
  kmac: CryptoKey,
): Promise<boolean> {
  let sig: Uint8Array;
  try {
    sig = fromBase64Url(mac);
  } catch {
    return false;
  }
  const msg = new TextEncoder().encode(canonicalJson(retired));
  // subtle.verify compares in constant time.
  return crypto.subtle.verify("HMAC", kmac, toBuffer(sig), toBuffer(msg));
}

function isBlob(b: unknown): b is EncryptedBlob {
  const x = b as Record<string, unknown> | null;
  return (
    typeof x === "object" &&
    x !== null &&
    typeof x.iv === "string" &&
    typeof x.data === "string"
  );
}

function isEntry(e: unknown): e is RetiredKey {
  const x = e as Record<string, unknown> | null;
  if (typeof x !== "object" || x === null) return false;
  const pk = x.publicKey as Record<string, unknown> | null;
  return (
    typeof x.kid === "string" &&
    typeof pk === "object" &&
    pk !== null &&
    typeof pk.spki === "string" &&
    isBlob(x.wrappedVaultKey) &&
    isBlob(x.encryptedPrivateKey) &&
    typeof x.retiredAt === "string"
  );
}

interface OpenEntry {
  entry: RetiredKey;
  /** Raw 32 bytes of the retired vault key. The caller zeroes it. */
  raw: Uint8Array;
}

/**
 * Verify the MAC of the keyring under `vaultKey`, then unwrap every retired
 * vault key with its AAD. Order matters: nothing is decrypted before the
 * whole array has authenticated.
 */
async function openRetiredEntries(
  bundle: VaultBundle,
  vaultKey: CryptoKey,
  userId: string,
): Promise<OpenEntry[]> {
  if (bundle.retired === undefined) {
    if (bundle.retiredMac !== undefined) {
      throw new RetiredKeyringError("retired_missing");
    }
    return [];
  }
  if (!Array.isArray(bundle.retired)) throw new RetiredKeyringError("malformed");
  if (typeof bundle.retiredMac !== "string" || bundle.retiredMac === "") {
    throw new RetiredKeyringError("mac_missing");
  }
  const kmac = await deriveRetiredMacKey(vaultKey, userId);
  let ok: boolean;
  try {
    ok = await verifyRetiredMac(bundle.retired, bundle.retiredMac, kmac);
  } catch {
    // canonicalJson refused the value: not something a client ever MACed.
    throw new RetiredKeyringError("malformed");
  }
  if (!ok) throw new RetiredKeyringError("mac_invalid");

  const kwrap = await deriveRetiredWrapKey(vaultKey, userId);
  const seen = new Set<string>();
  const out: OpenEntry[] = [];
  try {
    for (const entry of bundle.retired) {
      if (!isEntry(entry)) throw new RetiredKeyringError("malformed");
      if (seen.has(entry.kid)) throw new RetiredKeyringError("duplicate_kid");
      seen.add(entry.kid);
      let kid: string;
      try {
        kid = await computeKid(entry.publicKey);
      } catch {
        throw new RetiredKeyringError("malformed");
      }
      if (kid !== entry.kid) throw new RetiredKeyringError("kid_mismatch");
      let raw: Uint8Array;
      try {
        const pt = await crypto.subtle.decrypt(
          {
            name: "AES-GCM",
            iv: toBuffer(fromBase64Url(entry.wrappedVaultKey.iv)),
            additionalData: toBuffer(retiredAad(userId, entry.kid)),
          },
          kwrap,
          toBuffer(fromBase64Url(entry.wrappedVaultKey.data)),
        );
        raw = new Uint8Array(pt);
      } catch {
        throw new RetiredKeyringError("unwrap_failed");
      }
      if (raw.length !== 32) {
        raw.fill(0);
        throw new RetiredKeyringError("unwrap_failed");
      }
      out.push({ entry, raw });
    }
  } catch (e) {
    for (const o of out) o.raw.fill(0);
    throw e;
  }
  return out;
}

/** What openRetired returns per retired kid. */
export interface RetiredKeyAccess {
  /** The retired RSA private key (extractable, as decryptPrivateKey returns it). */
  priv: CryptoKey;
  /** Personal data key derived from the retired vault key, as derivePersonalDataKey does. */
  pdk: DataKey;
  /**
   * The retired vault key itself (extractable). A leaked-phrase re-key needs it
   * once more: the identity it derived signs the workspace handover entry.
   */
  vaultKey: CryptoKey;
}

/**
 * Open the retired keyring of a re-keyed vault.
 *
 * Verifies `retiredMac` under `kmac(vaultKey)` in constant time, unwraps each
 * entry's retired vault key with its AAD (so an entry moved to another kid or
 * user fails), decrypts the retired private key, and checks it against the
 * entry's public key and kid with verifyPublicKeyBinding.
 *
 * A bundle with no `retired` and no `retiredMac` returns an empty map. A
 * `retired` array without a valid MAC, or a MAC without its array, throws
 * RetiredKeyringError. A bundle whose keyring was stripped along with its MAC
 * is indistinguishable from a never-re-keyed one here: that is caught by the
 * device's pinned kid, not by this function.
 *
 * `userId` is required (it is the HKDF salt and part of the AAD) although the
 * bundle does not carry it.
 */
export async function openRetired(
  bundle: VaultBundle,
  vaultKey: CryptoKey,
  userId: string,
): Promise<Map<string, RetiredKeyAccess>> {
  const entries = await openRetiredEntries(bundle, vaultKey, userId);
  const result = new Map<string, RetiredKeyAccess>();
  try {
    for (const { entry, raw } of entries) {
      const oldKey = await importVaultKeyRaw(raw);
      let priv: CryptoKey;
      try {
        priv = await decryptPrivateKey(entry.encryptedPrivateKey, oldKey);
      } catch {
        throw new RetiredKeyringError("private_key_invalid");
      }
      try {
        await verifyPublicKeyBinding(priv, entry.publicKey, { kid: entry.kid });
      } catch {
        throw new RetiredKeyringError("private_key_invalid");
      }
      const pdk = await derivePersonalDataKey(oldKey, userId);
      result.set(entry.kid, { priv, pdk, vaultKey: oldKey });
    }
  } finally {
    for (const o of entries) o.raw.fill(0);
  }
  return result;
}

/** An unlocked vault: the output of an unlock plus the bundle and user it came from. */
export interface RekeyUnlock {
  bundle: VaultBundle;
  userId: string;
  /** The current (old) vault key. Must be extractable. */
  vaultKey: CryptoKey;
  /** The current (old) private key. */
  privateKey: CryptoKey;
  /** The current (old) public key. */
  publicKey: CryptoKey;
}

/**
 * The new credential material, derived by the caller exactly as for a password
 * change (for a KDF v2 account: deriveKdfSplit(newPassword, newSalt).vaultMK).
 */
export interface RekeyCredential {
  /** The new master key that will wrap the new vault key, derived with `salt`. */
  masterKey: CryptoKey;
  /** The fresh salt the new master key was derived with. */
  salt: Uint8Array;
  /**
   * The same new password derived with the CURRENT bundle's salt and the same
   * KDF parameters. Used only to refuse a password that still unlocks the
   * current bundle: `masterKey` carries a new salt and can never do that.
   */
  masterKeyAtOldSalt: CryptoKey;
}

export interface RekeyOptions {
  /** The re-key answers a leak: allows a second retired generation. */
  leaked?: boolean;
  /** Clock override for `retiredAt` / `rekeyedAt` (tests). */
  now?: Date;
  /** Use this keypair instead of generating one (tests, deterministic callers). */
  keypair?: CryptoKeyPair;
}

export interface RekeyResult {
  bundle: VaultBundle;
  /** Recovery phrase of the NEW vault key; show it once and require it typed back. */
  phrase: RecoveryPhrase;
  /** The new private key. */
  priv: CryptoKey;
  /** The new public key. */
  pub: CryptoKey;
  /** Non-fatal conditions the UI should surface. */
  warnings: string[];
}

/**
 * Re-key an unlocked vault after its recovery phrase leaked.
 *
 * Generates a new vault key K1 and keypair. The old pair moves to `retired`:
 * the old vault key wrapped under `kwrap(K1)` with AAD
 * "dekimu/retired/v1|userId|kid", the old private key carried verbatim (still
 * under the old vault key). Prior retired entries are re-wrapped under
 * `kwrap(K1)` with kid, publicKey, encryptedPrivateKey and retiredAt untouched.
 * K1 is wrapped under the new master key with the fresh salt. `retiredMac`
 * authenticates the whole array under `kmac(K1)`, `generation` increments.
 *
 * Refuses (RekeyError): more retired generations than allowed (1, or 2 with
 * `leaked`), a new keypair whose kid is already in the keyring or is the
 * current one, a salt that is short or equal to the current one, a stored
 * generation that is not a non-negative safe integer, and a new password that
 * still opens the current bundle (`masterKeyAtOldSalt` unwraps it).
 */
export async function rekeyVault(
  unlock: RekeyUnlock,
  credential: RekeyCredential,
  opts: RekeyOptions = {},
): Promise<RekeyResult> {
  const { bundle, userId, vaultKey } = unlock;
  requireUserId(userId);
  const now = (opts.now ?? new Date()).toISOString();

  // The unlocked vault key must be the one this bundle is wrapped under.
  try {
    const stored = await decryptPrivateKey(bundle.encryptedPrivateKey, vaultKey);
    await verifyPublicKeyBinding(stored, bundle.publicKey);
  } catch {
    throw new RekeyError("bad_input", "vault key does not belong to this bundle");
  }
  const generation: unknown = bundle.generation === undefined ? 0 : bundle.generation;
  if (typeof generation !== "number" || !Number.isSafeInteger(generation) || generation < 0) {
    throw new RekeyError("bad_input", "stored generation is not a non-negative integer");
  }

  // The unlocked pair must be the bundle's current pair.
  await verifyPublicKeyBinding(unlock.privateKey, bundle.publicKey);
  const oldKid = await computeKid(bundle.publicKey);
  if (oldKid !== (await computeKidForKey(unlock.publicKey))) {
    throw new RekeyError("bad_input", "unlocked public key is not the bundle's");
  }

  // Authenticates the existing keyring (MAC), so a truncated one is never extended.
  const prior = await openRetiredEntries(bundle, vaultKey, userId);
  const zeroPrior = () => {
    for (const p of prior) p.raw.fill(0);
  };
  let oldRaw: Uint8Array | undefined;
  try {
    const cap = opts.leaked === true ? MAX_RETIRED_LEAKED : MAX_RETIRED;
    if (prior.length + 1 > cap) {
      throw new RekeyError(
        "cap_exceeded",
        `a bundle keeps at most ${cap} retired generation(s)`,
      );
    }

    if (
      !(credential.salt instanceof Uint8Array) ||
      credential.salt.length < MIN_SALT_BYTES
    ) {
      throw new RekeyError("bad_input", "salt must be at least 16 bytes");
    }
    const newSalt = toBase64Url(credential.salt);
    if (newSalt === bundle.salt) {
      throw new RekeyError("credential_unchanged", "the salt must be fresh");
    }
    let opensOld = true;
    try {
      await decryptVaultKey(bundle.encryptedVaultKey, credential.masterKeyAtOldSalt);
    } catch {
      opensOld = false;
    }
    if (opensOld) {
      throw new RekeyError(
        "credential_unchanged",
        "the new credential still unlocks the current bundle",
      );
    }

    const newKeypair = opts.keypair ?? (await generateKeypair());
    const newPublic = await exportPublicKey(newKeypair.publicKey);
    try {
      await verifyPublicKeyBinding(newKeypair.privateKey, newPublic);
    } catch {
      throw new RekeyError("bad_input", "supplied keypair halves do not match");
    }
    const newKid = await computeKid(newPublic);
    if (newKid === oldKid || prior.some((p) => p.entry.kid === newKid)) {
      throw new RekeyError("kid_reused", "the new key id is already in the keyring");
    }

    const newVaultKey = await generateVaultKey();
    const kwrap = await deriveRetiredWrapKey(newVaultKey, userId);
    const kmac = await deriveRetiredMacKey(newVaultKey, userId);

    const retired: RetiredKey[] = [];
    for (const p of prior) {
      retired.push({
        ...p.entry,
        wrappedVaultKey: await wrapRetiredVaultKey(p.raw, kwrap, userId, p.entry.kid),
      });
    }
    oldRaw = await exportVaultKeyRaw(vaultKey);
    retired.push({
      kid: oldKid,
      publicKey: bundle.publicKey,
      wrappedVaultKey: await wrapRetiredVaultKey(oldRaw, kwrap, userId, oldKid),
      encryptedPrivateKey: bundle.encryptedPrivateKey,
      retiredAt: now,
    });

    const [encryptedVaultKey, encryptedPrivateKey, phrase, retiredMac] =
      await Promise.all([
        encryptVaultKey(newVaultKey, credential.masterKey),
        encryptPrivateKey(newKeypair.privateKey, newVaultKey),
        generateRecoveryPhrase(newVaultKey),
        computeRetiredMac(retired, kmac),
      ]);

    const warnings: string[] = [];
    if (retired.length > MAX_RETIRED) warnings.push("second_retired_generation");

    return {
      bundle: {
        encryptedVaultKey,
        encryptedPrivateKey,
        publicKey: newPublic,
        salt: newSalt,
        retired,
        retiredMac,
        generation: generation + 1,
        rekeyedAt: now,
      },
      phrase,
      priv: newKeypair.privateKey,
      pub: newKeypair.publicKey,
      warnings,
    };
  } finally {
    zeroPrior();
    oldRaw?.fill(0);
  }
}
