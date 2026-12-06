import { createCipheriv, createDecipheriv, randomBytes } from "node:crypto";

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

export function decryptField(value: string, key: EncryptionKey): string {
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
  constructor(readonly code: "not_encrypted" | "v1_refused" | "unreadable") {
    super(`field decryption failed: ${code}`);
    this.name = "FieldDecryptError";
  }
}

function fieldAad({ store, record, field }: FieldContext): Buffer {
  const parts = [store, record, field];
  if (parts.some((part) => typeof part !== "string" || part === "")) {
    throw new TypeError("field context needs a non-empty store, record and field");
  }
  // A JSON array keeps the parts separate whatever characters they contain.
  return Buffer.from(JSON.stringify(["enc:v2", ...parts]), "utf8");
}

/**
 * AES-256-GCM with the location bound as additional data.
 * Wire format: `enc:v2:<base64(iv || tag || ciphertext)>`.
 * The empty string is sealed too: a blanked value in the store is then an error.
 */
export function encryptFieldV2(plain: string, key: EncryptionKey, context: FieldContext): string {
  const iv = randomBytes(IV_BYTES);
  const cipher = createCipheriv("aes-256-gcm", key.bytes, iv);
  cipher.setAAD(fieldAad(context));
  const ct = Buffer.concat([cipher.update(plain, "utf8"), cipher.final()]);
  return PREFIX_V2 + Buffer.concat([iv, cipher.getAuthTag(), ct]).toString("base64");
}

/**
 * Fails closed: returns the plaintext or throws `FieldDecryptError`.
 * `acceptV1` is for a migration window only. A v1 value carries no location,
 * so while it is set a v1 ciphertext can still be moved between fields.
 */
export function decryptFieldV2(
  value: string,
  key: EncryptionKey,
  context: FieldContext,
  options: { acceptV1?: boolean } = {},
): string {
  const aad = fieldAad(context);
  // Stores can hand back a number, an object or nothing at all.
  if (typeof value !== "string") throw new FieldDecryptError("not_encrypted");
  const v2 = value.startsWith(PREFIX_V2);
  if (!v2) {
    if (!value.startsWith(PREFIX)) throw new FieldDecryptError("not_encrypted");
    if (!options.acceptV1) throw new FieldDecryptError("v1_refused");
  }
  try {
    return v2 ? open(value.slice(PREFIX_V2.length), key, aad) : open(value.slice(PREFIX.length), key);
  } catch {
    throw new FieldDecryptError("unreadable");
  }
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

export function decryptFields<T extends Record<string, unknown>>(
  obj: T,
  fieldList: readonly (keyof T)[],
  key: EncryptionKey,
): T {
  const out = { ...obj };
  for (const field of fieldList) {
    const current = out[field];
    if (typeof current === "string" && isEncrypted(current)) {
      (out as Record<string, unknown>)[field as string] = decryptField(
        current,
        key,
      );
    }
  }
  return out;
}
