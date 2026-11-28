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

describe("deriveKdfSplit", () => {
  it("is deterministic and the two outputs are independent", async () => {
    const a = await deriveKdfSplit("correct horse battery staple", SALT);
    const b = await deriveKdfSplit("correct horse battery staple", SALT);
    expect(hex(a.authKey)).toBe(hex(b.authKey));
    expect(a.authKey).toHaveLength(32);
    // vaultMK is non-extractable: its bytes are unreachable, only its use is.
    expect(a.vaultMK.extractable).toBe(false);
    expect(a.vaultMK.usages.sort()).toEqual(["unwrapKey", "wrapKey"]);
  });

  it("changes with the password and with the salt", async () => {
    const base = await deriveKdfSplit("pw-one", SALT);
    const otherPw = await deriveKdfSplit("pw-two", SALT);
    const otherSalt = await deriveKdfSplit("pw-one", SALT.map((x) => x ^ 0xff));
    expect(hex(otherPw.authKey)).not.toBe(hex(base.authKey));
    expect(hex(otherSalt.authKey)).not.toBe(hex(base.authKey));
  });

  it.skipIf(!hasNodeArgon2)("matches an independent Argon2id + HKDF implementation (node:crypto)", async () => {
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
    expect(hex(got.authKey)).toBe(auth.toString("hex"));
    expect(kdfAuthKeyToString(got.authKey)).toMatch(/^[A-Za-z0-9_-]{43}$/);
  });

  it("vaultMK wraps the vault key; the authKey cannot unwrap it", async () => {
    const { authKey, vaultMK } = await deriveKdfSplit("pw", SALT);
    const vaultKey = await generateVaultKey();
    const wrapped = await encryptVaultKey(vaultKey, vaultMK);
    await expect(decryptVaultKey(wrapped, vaultMK)).resolves.toBeDefined();

    // What id holds is authKey. Using it as the AES key must not open the wrap.
    const attacker = await crypto.subtle.importKey(
      "raw",
      authKey,
      { name: "AES-GCM", length: 256 },
      false,
      ["wrapKey", "unwrapKey"],
    );
    await expect(decryptVaultKey(wrapped, attacker)).rejects.toThrow();
  });
});

describe("parameter bounds (hostile prelogin)", () => {
  const b = KDF_PARAM_BOUNDS;
  it("accepts the defaults and the edges", () => {
    expect(() => assertKdfParams(KDF_PARAMS_V2, SALT)).not.toThrow();
    expect(() => assertKdfParams({ m: b.mMax, t: b.tMax, p: b.pMax }, SALT)).not.toThrow();
  });
  it.each([
    ["weak memory", { m: 8, t: 3, p: 1 }],
    ["weak passes", { m: 65_536, t: 1, p: 1 }],
    ["huge memory", { m: 4_194_304, t: 3, p: 1 }],
    ["huge passes", { m: 65_536, t: 1000, p: 1 }],
    ["zero lanes", { m: 65_536, t: 3, p: 0 }],
    ["fractional", { m: 65_536.5, t: 3, p: 1 }],
    ["NaN", { m: NaN, t: 3, p: 1 }],
    ["string", { m: "65536" as unknown as number, t: 3, p: 1 }],
  ])("rejects %s", async (_n, params) => {
    await expect(deriveKdfSplit("pw", SALT, params)).rejects.toBeInstanceOf(KdfParamsError);
  });
  it("rejects short and long salts", () => {
    expect(() => assertKdfParams(KDF_PARAMS_V2, new Uint8Array(8))).toThrow(KdfParamsError);
    expect(() => assertKdfParams(KDF_PARAMS_V2, new Uint8Array(65))).toThrow(KdfParamsError);
  });
});
