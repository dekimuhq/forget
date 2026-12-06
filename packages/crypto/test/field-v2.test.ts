import { randomBytes } from "node:crypto";
import { describe, expect, it } from "vitest";
import {
  decryptField,
  decryptFields,
  decryptFieldV2,
  encryptField,
  encryptFields,
  encryptFieldV2,
  FieldDecryptError,
  isEncrypted,
  loadKey,
  type FieldContext,
} from "../src/index";

const key = loadKey(randomBytes(32).toString("base64"));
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

const flipByte = (value: string, index: number): string => {
  const payload = Buffer.from(value.slice("enc:v2:".length), "base64");
  payload[index] = payload[index]! ^ 1;
  return "enc:v2:" + payload.toString("base64");
};

describe("enc:v2", () => {
  it("round-trips under the same context", () => {
    const sealed = encryptFieldV2("ES-B12345678", key, ctx);
    expect(sealed.startsWith("enc:v2:")).toBe(true);
    expect(decryptFieldV2(sealed, key, ctx)).toBe("ES-B12345678");
  });

  it("uses a fresh nonce on every write", () => {
    const ivs = new Set(
      Array.from({ length: 200 }, () =>
        Buffer.from(encryptFieldV2("same", key, ctx).slice(7), "base64").subarray(0, 12).toString("hex"),
      ),
    );
    expect(ivs.size).toBe(200);
  });

  it.each([
    ["store", { ...ctx, store: "app:other" }],
    ["record", { ...ctx, record: "user-2" }],
    ["field", { ...ctx, field: "iban" }],
  ])("refuses a value moved to another %s", (_name, other) => {
    const sealed = encryptFieldV2("secret", key, ctx);
    expect(codeOf(() => decryptFieldV2(sealed, key, other))).toBe("unreadable");
  });

  it("does not let context parts run into each other", () => {
    const sealed = encryptFieldV2("secret", key, { store: "a", record: "b:c", field: "d" });
    expect(codeOf(() => decryptFieldV2(sealed, key, { store: "a:b", record: "c", field: "d" }))).toBe("unreadable");
  });

  it.each(["store", "record", "field"] as const)("rejects an empty %s", (part) => {
    expect(() => encryptFieldV2("x", key, { ...ctx, [part]: "" })).toThrow(TypeError);
    expect(() => decryptFieldV2("enc:v2:AAAA", key, { ...ctx, [part]: "" })).toThrow(TypeError);
  });

  it("throws on a tampered iv, tag or ciphertext, a truncated value and a wrong key", () => {
    const sealed = encryptFieldV2("secret", key, ctx);
    for (const index of [0, 12, 28]) {
      expect(codeOf(() => decryptFieldV2(flipByte(sealed, index), key, ctx))).toBe("unreadable");
    }
    expect(codeOf(() => decryptFieldV2("enc:v2:" + randomBytes(27).toString("base64"), key, ctx))).toBe("unreadable");
    const other = loadKey(randomBytes(32).toString("base64"));
    expect(codeOf(() => decryptFieldV2(sealed, other, ctx))).toBe("unreadable");
  });

  it("never passes plaintext or a blanked field through", () => {
    expect(codeOf(() => decryptFieldV2("ES-B12345678", key, ctx))).toBe("not_encrypted");
    expect(codeOf(() => decryptFieldV2("", key, ctx))).toBe("not_encrypted");
    for (const value of [undefined, null, 42, {}]) {
      expect(codeOf(() => decryptFieldV2(value as unknown as string, key, ctx))).toBe("not_encrypted");
    }
  });

  it("seals the empty string, so blanking is distinguishable from clearing", () => {
    const sealed = encryptFieldV2("", key, ctx);
    expect(sealed.startsWith("enc:v2:")).toBe(true);
    expect(decryptFieldV2(sealed, key, ctx)).toBe("");
  });

  it("refuses v1 unless the caller is migrating, and then still fails closed", () => {
    const old = encryptField("secret", key);
    expect(codeOf(() => decryptFieldV2(old, key, ctx))).toBe("v1_refused");
    expect(decryptFieldV2(old, key, ctx, { acceptV1: true })).toBe("secret");
    const other = loadKey(randomBytes(32).toString("base64"));
    expect(codeOf(() => decryptFieldV2(old, other, ctx, { acceptV1: true }))).toBe("unreadable");
  });

  it("cannot be relabelled as v1", () => {
    const relabelled = "enc:v1:" + encryptFieldV2("secret", key, ctx).slice(7);
    expect(codeOf(() => decryptFieldV2(relabelled, key, ctx, { acceptV1: true }))).toBe("unreadable");
  });

  it("keeps the v1 helpers from mistaking v2 for plaintext", () => {
    const sealed = encryptFieldV2("secret", key, ctx);
    expect(isEncrypted(sealed)).toBe(true);
    expect(decryptField(sealed, key)).toBe("");
    expect(decryptFields({ taxId: sealed }, ["taxId"], key).taxId).toBe("");
    expect(encryptFields({ taxId: sealed }, ["taxId"], key).taxId).toBe(sealed);
  });
});
