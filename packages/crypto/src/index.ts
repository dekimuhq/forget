import { createCipheriv, createDecipheriv, createHmac, randomBytes } from "node:crypto";

export type { Signer } from "./signer";

/**
 * AES-256-GCM field encryption for application data.
 *
 * Wire format: `enc:v1:<base64(iv || tag || ciphertext)>`
 * - `iv`: 12 bytes, random per encrypt
 * - `tag`: 16 bytes (GCM authentication tag)
 * - `ciphertext`: UTF-8 plaintext, AES-256-GCM encrypted
 *
 * The `enc:v1:` prefix is how callers identify already-encrypted values
 * without keeping a parallel schema of encrypted-vs-plain fields.
 * Rotating versions: bump the prefix (`enc:v2:`) and add a second codepath
 * that handles both on decrypt, writes v2 on encrypt.
 *
 * Key management: every caller passes a 32-byte key (base64-decoded from
 * `DATA_ENCRYPTION_KEY` or equivalent). The package intentionally does
 * not read env vars — that keeps callers explicit about which key powers
 * which field and makes testing trivial.
 */

const PREFIX = "enc:v1:";
const PREFIX_V2 = "enc:v2:";
const IV_BYTES = 12;
const TAG_BYTES = 16;

export interface EncryptionKey {
  readonly bytes: Buffer;
}

/**
 * Wrap a 32-byte key buffer. Validates length once so downstream calls
 * can assume the key is sane.
 */
export function loadKey(rawBase64: string): EncryptionKey {
  if (!rawBase64) throw new Error("encryption key is required");
  const bytes = Buffer.from(rawBase64, "base64");
  if (bytes.length !== 32) {
    throw new Error("encryption key must decode to 32 bytes (base64)");
  }
  return { bytes };
}

export function encryptField(plain: string, key: EncryptionKey): string {
  if (plain === "") return "";
  const iv = randomBytes(IV_BYTES);
  const cipher = createCipheriv("aes-256-gcm", key.bytes, iv);
  const ct = Buffer.concat([cipher.update(plain, "utf8"), cipher.final()]);
  const tag = cipher.getAuthTag();
  return PREFIX + Buffer.concat([iv, tag, ct]).toString("base64");
}

/** Open `iv || tag || ciphertext`. Throws on anything that does not authenticate. */
function open(body: string, key: EncryptionKey, aad?: Buffer): string {
  const payload = Buffer.from(body, "base64");
  if (payload.length < IV_BYTES + TAG_BYTES) throw new Error("payload too short");
  const iv = payload.subarray(0, IV_BYTES);
  const tag = payload.subarray(IV_BYTES, IV_BYTES + TAG_BYTES);
  const ct = payload.subarray(IV_BYTES + TAG_BYTES);
  const decipher = createDecipheriv("aes-256-gcm", key.bytes, iv, { authTagLength: TAG_BYTES });
  if (aad) decipher.setAAD(aad);
  decipher.setAuthTag(tag);
  return Buffer.concat([decipher.update(ct), decipher.final()]).toString("utf8");
}

export interface DecryptFieldOptions {
  /**
   * Throw `FieldDecryptError` instead of returning `""` on a failure or passing
   * an unprefixed value through: `not_encrypted` for a value with no `enc:v1:`
   * prefix (or not a string), `unreadable` for one that does not open (and for
   * an `enc:v2:` value, which needs a context). `""` still returns `""`: v1
   * writes it for a cleared field, so v1 cannot tell cleared from blanked.
   */
  strict?: boolean;
}

export function decryptField(value: string, key: EncryptionKey, options: DecryptFieldOptions = {}): string {
  if (options.strict) {
    if (typeof value !== "string") throw new FieldDecryptError("not_encrypted");
    if (value === "") return "";
    if (value.startsWith(PREFIX_V2)) throw new FieldDecryptError("unreadable");
    if (!value.startsWith(PREFIX)) throw new FieldDecryptError("not_encrypted");
    try {
      return open(value.slice(PREFIX.length), key);
    } catch {
      throw new FieldDecryptError("unreadable");
    }
  }
  // v2 needs a context this signature cannot take: a failure, never a pass-through.
  if (value.startsWith(PREFIX_V2)) return "";
  if (value === "" || !value.startsWith(PREFIX)) return value;
  try {
    return open(value.slice(PREFIX.length), key);
  } catch {
    return "";
  }
}

export function isEncrypted(value: string): boolean {
  return value.startsWith(PREFIX) || value.startsWith(PREFIX_V2);
}

/**
 * Where an `enc:v2:` value lives. All three parts are authenticated, so a
 * ciphertext copied to another store, record or field does not open. Take them
 * from what you asked the store for, never from the value you read back.
 */
export interface FieldContext {
  /** Application and collection, e.g. "billing:profile". */
  readonly store: string;
  /** The owning record, e.g. a user or workspace id. */
  readonly record: string;
  readonly field: string;
}

export class FieldDecryptError extends Error {
  constructor(readonly code: "not_encrypted" | "v1_refused" | "unreadable" | "unknown_key" | "kid_required") {
    super(`field decryption failed: ${code}`);
    this.name = "FieldDecryptError";
  }
}

function fieldAad({ store, record, field }: FieldContext, kid?: string): Buffer {
  const parts = [store, record, field];
  if (parts.some((part) => typeof part !== "string" || part === "")) {
    throw new TypeError("field context needs a non-empty store, record and field");
  }
  // A JSON array keeps the parts separate whatever characters they contain.
  // The key id is authenticated too, so it cannot be relabelled or stripped.
  return Buffer.from(JSON.stringify(kid === undefined ? ["enc:v2", ...parts] : ["enc:v2", ...parts, kid]), "utf8");
}

/**
 * The keys of one `enc:v2` field family: `current` writes, every key reads.
 * `previous` holds keys being rotated out; drop one only after
 * `rotateFieldV2` has re-written every value under it.
 */
export interface FieldKeyring {
  readonly current: EncryptionKey;
  readonly previous: readonly EncryptionKey[];
}

const KID_PATTERN = /^[A-Za-z0-9_-]{11}$/;
const kidCache = new WeakMap<EncryptionKey, string>();

/**
 * The id a keyring writes into each value: 8 bytes of HMAC-SHA-256 under the
 * key, base64url (11 characters). Derived, so it cannot be mislabelled in
 * configuration, and it says nothing about the key.
 */
export function fieldKeyId(key: EncryptionKey): string {
  let kid = kidCache.get(key);
  if (kid === undefined) {
    kid = createHmac("sha256", key.bytes).update("dekimu enc:v2 key id").digest().subarray(0, 8).toString("base64url");
    kidCache.set(key, kid);
  }
  return kid;
}

/**
 * Load a keyring from base64 keys: the current one, and the previous ones as a
 * list or a comma-separated string (blanks ignored), e.g. from
 * `FIELD_ENCRYPTION_KEY` and `FIELD_ENCRYPTION_KEYS_PREVIOUS`.
 */
export function loadKeyring(current: string, previous: string | readonly string[] = []): FieldKeyring {
  const list = typeof previous === "string" ? previous.split(",") : previous;
  const ring: FieldKeyring = {
    current: loadKey(current),
    previous: list.map((raw) => raw.trim()).filter((raw) => raw !== "").map(loadKey),
  };
  const ids = [ring.current, ...ring.previous].map(fieldKeyId);
  if (new Set(ids).size !== ids.length) throw new Error("keyring holds the same key twice");
  return ring;
}

function isKeyring(key: EncryptionKey | FieldKeyring): key is FieldKeyring {
  return "current" in key;
}

function keysOf(key: EncryptionKey | FieldKeyring): EncryptionKey[] {
  return isKeyring(key) ? [key.current, ...key.previous] : [key];
}

/**
 * AES-256-GCM with the location bound as additional data.
 * Wire format: `enc:v2:<base64(iv || tag || ciphertext)>` under a single key, and
 * `enc:v2:<kid>:<base64(iv || tag || ciphertext)>` under a keyring (the current
 * key, named by `fieldKeyId`). The empty string is sealed too: a blanked value
 * in the store is then an error.
 */
export function encryptFieldV2(plain: string, key: EncryptionKey | FieldKeyring, context: FieldContext): string {
  const kid = isKeyring(key) ? fieldKeyId(key.current) : undefined;
  const aad = fieldAad(context, kid);
  const iv = randomBytes(IV_BYTES);
  const cipher = createCipheriv("aes-256-gcm", isKeyring(key) ? key.current.bytes : key.bytes, iv);
  cipher.setAAD(aad);
  const ct = Buffer.concat([cipher.update(plain, "utf8"), cipher.final()]);
  return PREFIX_V2 + (kid === undefined ? "" : `${kid}:`) + Buffer.concat([iv, cipher.getAuthTag(), ct]).toString("base64");
}

export interface DecryptFieldV2Options {
  /**
   * Also open `enc:v1:` values, for a migration window only. A v1 value carries
   * no location, so while this is set a v1 ciphertext can still be moved
   * between fields.
   */
  acceptV1?: boolean;
  /** The key `enc:v1:` values are under, when it is not the v2 key (default: each v2 key). */
  v1Key?: EncryptionKey;
  /**
   * Refuse kid-less `enc:v2:` values (`kid_required`). Set it once a rotation
   * has re-written every value, so a kid-less value put back is an error.
   */
  requireKid?: boolean;
}

/**
 * Fails closed: returns the plaintext or throws `FieldDecryptError`.
 * A keyed value opens only under the key its id names (`unknown_key` when the
 * id is not one of `key`); a kid-less value, written before key ids, is tried
 * under every key, the current one first.
 */
export function decryptFieldV2(
  value: string,
  key: EncryptionKey | FieldKeyring,
  context: FieldContext,
  options: DecryptFieldV2Options = {},
): string {
  fieldAad(context);
  // Stores can hand back a number, an object or nothing at all.
  if (typeof value !== "string") throw new FieldDecryptError("not_encrypted");
  if (!value.startsWith(PREFIX_V2)) {
    if (!value.startsWith(PREFIX)) throw new FieldDecryptError("not_encrypted");
    if (!options.acceptV1) throw new FieldDecryptError("v1_refused");
    return openUnder(options.v1Key ? [options.v1Key] : keysOf(key), value.slice(PREFIX.length));
  }
  const body = value.slice(PREFIX_V2.length);
  const sep = body.indexOf(":");
  if (sep === -1) {
    if (options.requireKid) throw new FieldDecryptError("kid_required");
    return openUnder(keysOf(key), body, fieldAad(context));
  }
  const kid = body.slice(0, sep);
  if (!KID_PATTERN.test(kid)) throw new FieldDecryptError("unreadable");
  const named = keysOf(key).find((k) => fieldKeyId(k) === kid);
  if (!named) throw new FieldDecryptError("unknown_key");
  return openUnder([named], body.slice(sep + 1), fieldAad(context, kid));
}

/** The first key that authenticates `body` opens it; none: `unreadable`. */
function openUnder(keys: readonly EncryptionKey[], body: string, aad?: Buffer): string {
  for (const k of keys) {
    try {
      return open(body, k, aad);
    } catch {
      // A wrong key and a tampered value look the same: try the next key.
    }
  }
  throw new FieldDecryptError("unreadable");
}

/**
 * Re-write a stored value under the keyring's current key, for a rotation or
 * a v1 migration backfill. Returns `value` itself when it is already keyed to
 * the current key (it is still opened, so the backfill also checks it), else a
 * new ciphertext to write back. Throws `FieldDecryptError` like `decryptFieldV2`.
 */
export function rotateFieldV2(
  value: string,
  keyring: FieldKeyring,
  context: FieldContext,
  options: DecryptFieldV2Options = {},
): string {
  const plain = decryptFieldV2(value, keyring, context, options);
  if (value.startsWith(`${PREFIX_V2}${fieldKeyId(keyring.current)}:`)) return value;
  return encryptFieldV2(plain, keyring, context);
}

/**
 * Encrypt every string-valued field whose key is in `fieldList`. Fields
 * absent from the object are left untouched. Non-string values on listed
 * keys are left unchanged (callers should not register non-string keys).
 *
 * Shape is preserved — the returned object is a shallow clone with only
 * the listed fields replaced.
 */
export function encryptFields<T extends Record<string, unknown>>(
  obj: T,
  fieldList: readonly (keyof T)[],
  key: EncryptionKey,
): T {
  const out = { ...obj };
  for (const field of fieldList) {
    const current = out[field];
    if (typeof current === "string" && current !== "" && !isEncrypted(current)) {
      (out as Record<string, unknown>)[field as string] = encryptField(
        current,
        key,
      );
    }
  }
  return out;
}

/**
 * With `strict`, a listed field that is present but not a string, or a
 * non-empty unencrypted string, throws `not_encrypted` instead of being left
 * as it is, and a failure throws. An absent (undefined) field stays absent.
 */
export function decryptFields<T extends Record<string, unknown>>(
  obj: T,
  fieldList: readonly (keyof T)[],
  key: EncryptionKey,
  options: DecryptFieldOptions = {},
): T {
  const out = { ...obj };
  for (const field of fieldList) {
    const current = out[field];
    if (options.strict && current !== undefined && typeof current !== "string") {
      throw new FieldDecryptError("not_encrypted");
    }
    if (typeof current === "string" && (isEncrypted(current) || (options.strict && current !== ""))) {
      (out as Record<string, unknown>)[field as string] = decryptField(
        current,
        key,
        options,
      );
    }
  }
  return out;
}
