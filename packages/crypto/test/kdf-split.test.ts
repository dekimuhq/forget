import { describe, it, expect } from "vitest";
import { argon2id } from "hash-wasm";
import { hkdfSync, argon2Sync } from "node:crypto";
import {
  deriveKdfSplit,
  assertKdfParams,
  kdfAuthKeyToString,
  KdfParamsError,
  KDF_PARAMS_V2,
  KDF_PARAM_BOUNDS,
  generateVaultKey,
  encryptVaultKey,
  decryptVaultKey,
} from "../src/vault/index.js";

const hex = (u: Uint8Array) => Buffer.from(u).toString("hex");
const SALT = new Uint8Array(32).map((_, i) => i + 1);

// node:crypto.argon2Sync (Node >= 24.7) is the independent implementation. Its
// output for the RFC 9106 section 5.3 inputs equals the RFC's published tag
// (0d640df5...e659, checked when this test was written). hash-wasm has no
// associatedData option, so the RFC vector itself cannot be run through it:
// the check here is hash-wasm == node:crypto on the same inputs, secret included.
const hasNodeArgon2 = typeof argon2Sync === "function";

describe.skipIf(!hasNodeArgon2)("Argon2id primitive (hash-wasm vs node:crypto)", () => {
  it("agrees on plain, multi-lane and keyed (secret) inputs", async () => {
    const cases = [
      { p: 1, t: 3, m: 64 },
      { p: 4, t: 3, m: 32 },
    ];
    for (const c of cases) {
      const wasm = await argon2id({
        password: new Uint8Array(32).fill(1),
        salt: new Uint8Array(16).fill(2),
        secret: new Uint8Array(8).fill(3),
        parallelism: c.p,
        iterations: c.t,
        memorySize: c.m,
        hashLength: 32,
        outputType: "hex",
      });
      const node = argon2Sync("argon2id", {
        message: Buffer.alloc(32, 1),
        nonce: Buffer.alloc(16, 2),
        secret: Buffer.alloc(8, 3),
        parallelism: c.p,
        tagLength: 32,
        memory: c.m,
        passes: c.t,
      });
      expect(wasm).toBe(node.toString("hex"));
    }
  });
});

async function aesKeyFromBytes(raw: Uint8Array): Promise<CryptoKey> {
  return crypto.subtle.importKey("raw", raw, { name: "AES-GCM", length: 256 }, false, [
    "wrapKey",
    "unwrapKey",
  ]);
}

describe("deriveKdfSplit", () => {
  it("is deterministic: two derivations give the same authKey and an interchangeable vaultMK", async () => {
    const a = await deriveKdfSplit("correct horse battery staple", SALT);
    const b = await deriveKdfSplit("correct horse battery staple", SALT);
    expect(hex(a.authKey)).toBe(hex(b.authKey));
    expect(a.authKey).toHaveLength(32);
    expect(a.vaultMK.extractable).toBe(false);
    expect([...a.vaultMK.usages].sort()).toEqual(["unwrapKey", "wrapKey"]);
    // A wrap made under one derivation opens under the other: this is what
    // "the user can unlock tomorrow" means.
    const vaultKey = await generateVaultKey();
    const wrapped = await encryptVaultKey(vaultKey, a.vaultMK);
    await expect(decryptVaultKey(wrapped, b.vaultMK)).resolves.toBeDefined();
  });

  it("changes with the password and with the salt, for both outputs", async () => {
    const base = await deriveKdfSplit("pw-one", SALT);
    const otherPw = await deriveKdfSplit("pw-two", SALT);
    const otherSalt = await deriveKdfSplit("pw-one", SALT.map((x) => x ^ 0xff));
    expect(hex(otherPw.authKey)).not.toBe(hex(base.authKey));
    expect(hex(otherSalt.authKey)).not.toBe(hex(base.authKey));
    const wrapped = await encryptVaultKey(await generateVaultKey(), base.vaultMK);
    await expect(decryptVaultKey(wrapped, otherPw.vaultMK)).rejects.toThrow();
    await expect(decryptVaultKey(wrapped, otherSalt.vaultMK)).rejects.toThrow();
  });

  it.skipIf(!hasNodeArgon2)(
    "matches an independent Argon2id + HKDF implementation (node:crypto) for BOTH outputs",
    async () => {
      const pw = "pässwörd ✓";
      const got = await deriveKdfSplit(pw, SALT);
      const k = argon2Sync("argon2id", {
        message: Buffer.from(pw, "utf8"),
        nonce: Buffer.from(SALT),
        parallelism: KDF_PARAMS_V2.p,
        tagLength: 32,
        memory: KDF_PARAMS_V2.m,
        passes: KDF_PARAMS_V2.t,
      });
      const auth = Buffer.from(hkdfSync("sha256", k, Buffer.alloc(0), "dekimu/auth/v2", 32));
      const vault = Buffer.from(hkdfSync("sha256", k, Buffer.alloc(0), "dekimu/vault/v2", 32));
      expect(hex(got.authKey)).toBe(auth.toString("hex"));
      expect(kdfAuthKeyToString(got.authKey)).toMatch(/^[A-Za-z0-9_-]{43}$/);
      // vaultMK is non-extractable, so prove equality by use: wrap with ours,
      // unwrap with a key built from the independently derived bytes.
      const wrapped = await encryptVaultKey(await generateVaultKey(), got.vaultMK);
      await expect(
        decryptVaultKey(wrapped, await aesKeyFromBytes(vault)),
      ).resolves.toBeDefined();
      expect(vault.toString("hex")).not.toBe(auth.toString("hex"));
    },
  );

  it("the authKey cannot unwrap the vault key", async () => {
    const { authKey, vaultMK } = await deriveKdfSplit("pw", SALT);
    const wrapped = await encryptVaultKey(await generateVaultKey(), vaultMK);
    await expect(decryptVaultKey(wrapped, vaultMK)).resolves.toBeDefined();
    await expect(decryptVaultKey(wrapped, await aesKeyFromBytes(authKey))).rejects.toThrow();
  });

  it("rejects an empty or non-string password", async () => {
    await expect(deriveKdfSplit("", SALT)).rejects.toBeInstanceOf(KdfParamsError);
    await expect(deriveKdfSplit(new Uint8Array(4) as unknown as string, SALT)).rejects.toBeInstanceOf(
      KdfParamsError,
    );
  });
});

describe("parameter bounds (hostile prelogin)", () => {
  const b = KDF_PARAM_BOUNDS;
  const ok = { m: b.mMin, t: b.tMin, p: b.pMin };
  const bad = (over: object) => ({ ...ok, ...over });

  it("accepts the defaults and every edge", () => {
    expect(() => assertKdfParams(KDF_PARAMS_V2, SALT)).not.toThrow();
    expect(() => assertKdfParams({ m: b.mMax, t: b.tMax, p: b.pMax }, SALT)).not.toThrow();
    for (const n of [b.saltMin, 32, b.saltMax]) {
      expect(() => assertKdfParams(ok, new Uint8Array(n))).not.toThrow();
    }
  });

  it.each([
    ["m below floor", bad({ m: b.mMin - 1 })],
    ["m above ceiling", bad({ m: b.mMax + 1 })],
    ["t below floor", bad({ t: b.tMin - 1 })],
    ["t above ceiling", bad({ t: b.tMax + 1 })],
    ["p zero", bad({ p: 0 })],
    ["p above ceiling", bad({ p: b.pMax + 1 })],
    ["m fractional", bad({ m: 65_536.5 })],
    ["t fractional", bad({ t: 3.5 })],
    ["p fractional", bad({ p: 1.5 })],
    ["m NaN", bad({ m: NaN })],
    ["t NaN", bad({ t: NaN })],
    ["p Infinity", bad({ p: Infinity })],
    ["m string", bad({ m: "65536" })],
    ["t string", bad({ t: "3" })],
    ["p string", bad({ p: "1" })],
    ["null params", null],
    ["missing fields", {}],
  ])("rejects %s", async (_n, params) => {
    expect(() => assertKdfParams(params, SALT)).toThrow(KdfParamsError);
    await expect(deriveKdfSplit("pw", SALT, params as never)).rejects.toBeInstanceOf(KdfParamsError);
  });

  it("rejects salts outside 16..64 bytes and non-binary salts, through deriveKdfSplit", async () => {
    for (const bad of [new Uint8Array(15), new Uint8Array(65), "x".repeat(32), null, [1, 2, 3]]) {
      await expect(deriveKdfSplit("pw", bad as never)).rejects.toBeInstanceOf(KdfParamsError);
    }
  });

  it("a salt with a spoofed own `length` is judged by its real byteLength", () => {
    const spoof = new Uint8Array(8);
    Object.defineProperty(spoof, "length", { value: 16 });
    expect(() => assertKdfParams(ok, spoof)).toThrow(KdfParamsError);
  });

  it("returns private copies: a getter or later mutation cannot change what is used", () => {
    let reads = 0;
    const sneaky = {
      get m() {
        return reads++ === 0 ? b.mMin : 8;
      },
      t: b.tMin,
      p: b.pMin,
    };
    const salt = new Uint8Array(32).fill(7);
    const out = assertKdfParams(sneaky, salt);
    expect(out.params.m).toBe(b.mMin);
    salt.fill(9);
    expect(out.salt[0]).toBe(7);
  });
});
