import { randomBytes } from "node:crypto";
import { describe, expect, it } from "vitest";
import {
  decryptField,
  decryptFields,
  decryptFieldV2,
  encryptField,
  encryptFieldV2,
  FieldDecryptError,
  fieldKeyId,
  loadKey,
  loadKeyring,
  rotateFieldV2,
  type FieldContext,
  type FieldKeyring,
} from "../src/index";

const raw = () => randomBytes(32).toString("base64");
const ctx: FieldContext = { store: "app:profile", record: "user-1", field: "taxId" };

const codeOf = (fn: () => unknown): string => {
  try {
    fn();
  } catch (err) {
    if (err instanceof FieldDecryptError) return err.code;
    throw err;
  }
  return "no error";
};

/** `enc:v2:<kid>:<body>` split into its parts. */
const parts = (value: string): { kid: string; body: string } => {
  const m = /^enc:v2:([^:]+):(.+)$/.exec(value);
  if (!m) throw new Error(`not a keyed v2 value: ${value}`);
  return { kid: m[1]!, body: m[2]! };
};

describe("enc:v2 key ids", () => {
  it("derives a stable 11-character id from the key, different per key", () => {
    const rawA = raw();
    const a = loadKey(rawA);
    expect(fieldKeyId(a)).toMatch(/^[A-Za-z0-9_-]{11}$/);
    expect(fieldKeyId(loadKey(rawA))).toBe(fieldKeyId(a));
    expect(fieldKeyId(loadKey(raw()))).not.toBe(fieldKeyId(a));
  });

  it("loads a keyring from the current key and a comma-separated or listed previous set", () => {
    const [c, p1, p2] = [raw(), raw(), raw()];
    const ring = loadKeyring(c, ` ${p1}, ${p2} ,`);
    expect(fieldKeyId(ring.current)).toBe(fieldKeyId(loadKey(c)));
    expect(ring.previous.map(fieldKeyId)).toEqual([p1, p2].map((k) => fieldKeyId(loadKey(k))));
    expect(loadKeyring(c, [p1]).previous).toHaveLength(1);
    expect(loadKeyring(c).previous).toEqual([]);
    expect(loadKeyring(c, "").previous).toEqual([]);
  });

  it("refuses a keyring that repeats a key or holds a malformed one", () => {
    const c = raw();
    expect(() => loadKeyring(c, c)).toThrow(/twice/);
    expect(() => loadKeyring(c, "not-a-key")).toThrow(/32 bytes/);
  });
});

describe("enc:v2 with a keyring", () => {
  it("writes with the current key and names it", () => {
    const ring = loadKeyring(raw(), raw());
    const sealed = encryptFieldV2("ES-B12345678", ring, ctx);
    expect(parts(sealed).kid).toBe(fieldKeyId(ring.current));
    expect(decryptFieldV2(sealed, ring, ctx)).toBe("ES-B12345678");
  });

  it("a single key still writes the kid-less format of earlier versions", () => {
    const sealed = encryptFieldV2("x", loadKey(raw()), ctx);
    expect(sealed).toMatch(/^enc:v2:[A-Za-z0-9+/=]+$/);
  });

  it("rotation round trip: old values open under the previous key, rotate re-writes them under the current one", () => {
    const oldRaw = raw();
    const newRaw = raw();
    const before: FieldKeyring = loadKeyring(oldRaw);
    const sealedOld = encryptFieldV2("secret", before, ctx);

    const during = loadKeyring(newRaw, oldRaw);
    expect(decryptFieldV2(sealedOld, during, ctx)).toBe("secret");
    const rotated = rotateFieldV2(sealedOld, during, ctx);
    expect(rotated).not.toBe(sealedOld);
    expect(parts(rotated).kid).toBe(fieldKeyId(during.current));

    // After the old key is dropped, the rotated value still opens and the old one does not.
    const after = loadKeyring(newRaw);
    expect(decryptFieldV2(rotated, after, ctx)).toBe("secret");
    expect(codeOf(() => decryptFieldV2(sealedOld, after, ctx))).toBe("unknown_key");
    // Rotating a value already under the current key leaves it as it is.
    expect(rotateFieldV2(rotated, after, ctx)).toBe(rotated);
  });

  it("opens kid-less values written before key ids with any key of the ring, and rotate adds the id", () => {
    const legacyRaw = raw();
    const legacy = encryptFieldV2("secret", loadKey(legacyRaw), ctx);
    expect(decryptFieldV2(legacy, loadKeyring(legacyRaw), ctx)).toBe("secret");
    const ring = loadKeyring(raw(), legacyRaw);
    expect(decryptFieldV2(legacy, ring, ctx)).toBe("secret");
    const rotated = rotateFieldV2(legacy, ring, ctx);
    expect(parts(rotated).kid).toBe(fieldKeyId(ring.current));
    expect(codeOf(() => decryptFieldV2(legacy, loadKeyring(raw()), ctx))).toBe("unreadable");
  });

  it("a single key opens a keyed value only when the id is its own", () => {
    const keyRaw = raw();
    const sealed = encryptFieldV2("secret", loadKeyring(keyRaw), ctx);
    expect(decryptFieldV2(sealed, loadKey(keyRaw), ctx)).toBe("secret");
    expect(codeOf(() => decryptFieldV2(sealed, loadKey(raw()), ctx))).toBe("unknown_key");
  });

  it("refuses an unknown, relabelled, stripped or malformed key id", () => {
    const [a, b] = [raw(), raw()];
    const ring = loadKeyring(a, b);
    const sealed = encryptFieldV2("secret", ring, ctx);
    const { body } = parts(sealed);
    // Not in the ring.
    expect(codeOf(() => decryptFieldV2(`enc:v2:${fieldKeyId(loadKey(raw()))}:${body}`, ring, ctx))).toBe("unknown_key");
    // Relabelled to the other key of the ring: the id is authenticated, so it fails.
    const other = fieldKeyId(ring.previous[0]!);
    expect(codeOf(() => decryptFieldV2(`enc:v2:${other}:${body}`, ring, ctx))).toBe("unreadable");
    // Stripped back to the kid-less format: the right key is tried and still fails.
    expect(codeOf(() => decryptFieldV2(`enc:v2:${body}`, ring, ctx))).toBe("unreadable");
    for (const kid of ["", "short", "has space!!", `${fieldKeyId(ring.current)}:x`]) {
      expect(codeOf(() => decryptFieldV2(`enc:v2:${kid}:${body}`, ring, ctx))).toMatch(/unreadable|unknown_key/);
    }
  });

  it("fails closed on tampering and on a value moved to another place", () => {
    const ring = loadKeyring(raw());
    const sealed = encryptFieldV2("secret", ring, ctx);
    const { kid, body } = parts(sealed);
    for (const index of [0, 12, 28]) {
      const payload = Buffer.from(body, "base64");
      payload[index] = payload[index]! ^ 1;
      expect(codeOf(() => decryptFieldV2(`enc:v2:${kid}:${payload.toString("base64")}`, ring, ctx))).toBe("unreadable");
    }
    expect(codeOf(() => decryptFieldV2(sealed, ring, { ...ctx, record: "user-2" }))).toBe("unreadable");
    expect(codeOf(() => rotateFieldV2(sealed, ring, { ...ctx, field: "iban" }))).toBe("unreadable");
  });

  it("migrates enc:v1 under a separate key when the caller passes it", () => {
    const dataKey = loadKey(raw());
    const ring = loadKeyring(raw());
    const old = encryptField("secret", dataKey);
    expect(codeOf(() => decryptFieldV2(old, ring, ctx))).toBe("v1_refused");
    expect(codeOf(() => decryptFieldV2(old, ring, ctx, { acceptV1: true }))).toBe("unreadable");
    expect(decryptFieldV2(old, ring, ctx, { acceptV1: true, v1Key: dataKey })).toBe("secret");
    const rotated = rotateFieldV2(old, ring, ctx, { acceptV1: true, v1Key: dataKey });
    expect(parts(rotated).kid).toBe(fieldKeyId(ring.current));
    expect(decryptFieldV2(rotated, ring, ctx)).toBe("secret");
    expect(codeOf(() => rotateFieldV2(old, ring, ctx))).toBe("v1_refused");
  });

  it("rotate never turns plaintext into a sealed value", () => {
    const ring = loadKeyring(raw());
    expect(codeOf(() => rotateFieldV2("ES-B12345678", ring, ctx, { acceptV1: true }))).toBe("not_encrypted");
  });
});

describe("enc:v2 known answer from 1.16.0", () => {
  // Written by the published @dekimuhq/crypto 1.16.0 `encryptFieldV2` (kid-less format)
  // under the key 0x01..0x20 and this context. Pins that the keyring code still opens it.
  const KAT_KEY = Buffer.from(Array.from({ length: 32 }, (_, i) => i + 1)).toString("base64");
  const KAT_CTX: FieldContext = { store: "kat:profile", record: "user-kat", field: "taxId" };
  const KAT_VALUE = "enc:v2:CPMu2Z1jhJPugoLtcqkQHptYthERgltqu7mRn24h0KSRMFaebeZzcQ==";

  it("opens under the single key and under a ring that holds it as a previous key", () => {
    expect(KAT_KEY).toBe("AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA=");
    expect(decryptFieldV2(KAT_VALUE, loadKey(KAT_KEY), KAT_CTX)).toBe("ES-B12345678");
    const ring = loadKeyring(raw(), KAT_KEY);
    expect(decryptFieldV2(KAT_VALUE, ring, KAT_CTX)).toBe("ES-B12345678");
    expect(codeOf(() => decryptFieldV2(KAT_VALUE, ring, { ...KAT_CTX, record: "other" }))).toBe("unreadable");
  });
});

describe("enc:v2 requireKid", () => {
  it("refuses kid-less values when asked, so a store can prove rotation is complete", () => {
    const keyRaw = raw();
    const ring = loadKeyring(keyRaw);
    const legacy = encryptFieldV2("secret", loadKey(keyRaw), ctx);
    const keyed = encryptFieldV2("secret", ring, ctx);
    expect(decryptFieldV2(legacy, ring, ctx)).toBe("secret");
    expect(codeOf(() => decryptFieldV2(legacy, ring, ctx, { requireKid: true }))).toBe("kid_required");
    expect(codeOf(() => decryptFieldV2(legacy, loadKey(keyRaw), ctx, { requireKid: true }))).toBe("kid_required");
    expect(decryptFieldV2(keyed, ring, ctx, { requireKid: true })).toBe("secret");
    expect(rotateFieldV2(keyed, ring, ctx, { requireKid: true })).toBe(keyed);
  });
});

describe("enc:v1 strict mode", () => {
  const key = loadKey(raw());

  it("keeps the default unchanged: \"\" on failure, plaintext passed through", () => {
    const tampered = encryptField("secret", loadKey(raw()));
    expect(decryptField(tampered, key)).toBe("");
    expect(decryptField("plain", key)).toBe("plain");
  });

  it("throws instead of returning \"\" or passing plaintext through", () => {
    expect(decryptField(encryptField("secret", key), key, { strict: true })).toBe("secret");
    expect(codeOf(() => decryptField(encryptField("secret", loadKey(raw())), key, { strict: true }))).toBe("unreadable");
    expect(codeOf(() => decryptField("plain", key, { strict: true }))).toBe("not_encrypted");
    expect(codeOf(() => decryptField(encryptFieldV2("secret", key, ctx), key, { strict: true }))).toBe("unreadable");
    for (const value of [undefined, null, 42, {}]) {
      expect(codeOf(() => decryptField(value as unknown as string, key, { strict: true }))).toBe("not_encrypted");
    }
  });

  it("still returns \"\" for the empty value v1 writes for a cleared field", () => {
    expect(encryptField("", key)).toBe("");
    expect(decryptField("", key, { strict: true })).toBe("");
  });

  it("applies to decryptFields too", () => {
    const sealed = { taxId: encryptField("secret", key), note: "free text" };
    expect(decryptFields(sealed, ["taxId"], key, { strict: true }).taxId).toBe("secret");
    expect(codeOf(() => decryptFields({ taxId: "plain" }, ["taxId"], key, { strict: true }))).toBe("not_encrypted");
    expect(decryptFields({ taxId: "" }, ["taxId"], key, { strict: true }).taxId).toBe("");
    expect(decryptFields({ taxId: "plain" }, ["taxId"], key).taxId).toBe("plain");
  });

  it("throws for a listed field that is present but not a string", () => {
    for (const value of [42, {}, null, true, []]) {
      expect(codeOf(() => decryptFields({ taxId: value }, ["taxId"], key, { strict: true }))).toBe("not_encrypted");
      expect(decryptFields({ taxId: value }, ["taxId"], key).taxId).toBe(value);
    }
    // Absent stays absent.
    expect(decryptFields({ note: "x" } as Record<string, unknown>, ["taxId"], key, { strict: true })).toEqual({ note: "x" });
  });
});
