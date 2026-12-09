import { describe, it, expect, beforeAll } from "vitest";
import { createCipheriv, createHmac, hkdfSync } from "node:crypto";
import {
  provisionVault,
  unlockVault,
  unlockVaultWithRecovery,
  deriveKey,
  generateSalt,
  decryptVaultKey,
  recoverVaultKey,
  derivePersonalDataKey,
  exportPrivateKeyPkcs8,
  rekeyVault,
  openRetired,
  deriveRetiredWrapKey,
  deriveRetiredMacKey,
  canonicalJson,
  RetiredKeyringError,
  RekeyError,
  type VaultBundle,
  type RetiredKey,
  type RekeyUnlock,
} from "../src/vault/index.js";
import { exportVaultKeyRaw, importVaultKeyRaw, generateVaultKey } from "../src/vault/derive.js";
import { toBase64Url } from "../src/vault/encoding.js";

const hex = (u: Uint8Array | Buffer) => Buffer.from(u).toString("hex");
const USER = "user-123";
const PW0 = "correct horse battery staple 0";
const PW1 = "correct horse battery staple 1";
const PW2 = "correct horse battery staple 2";

// Independent derivation (node:crypto), never through the library.
const nodeKey = (k: Uint8Array, userId: string, info: string) =>
  Buffer.from(hkdfSync("sha256", k, userId, info, 32));

describe("canonicalJson (RFC 8785)", () => {
  it("matches the RFC 8785 section 3.2.2 sample", () => {
    const input = {
      numbers: [333333333.33333329, 1e30, 4.5, 2e-3, 0.000000000000000000000000001],
      string: "\u20ac$\u000F\u000aA'\u0042\u0022\u005c\\\"/",
      literals: [null, true, false],
    };
    expect(canonicalJson(input)).toBe(
      '{"literals":[null,true,false],"numbers":[333333333.3333333,1e+30,4.5,0.002,1e-27],"string":"€$\\u000f\\nA\'B\\"\\\\\\\\\\"/"}',
    );
  });

  it("sorts keys by UTF-16 code units (RFC 8785 section 3.2.3)", () => {
    const input = {
      "€": "Euro Sign",
      "\r": "Carriage Return",
      "\ufb33": "Hebrew Letter Dalet With Dagesh",
      "1": "One",
      "\ud83d\ude00": "Emoji: Grinning Face",
      "\u0080": "Control",
      "ö": "Latin Small Letter O With Diaeresis",
    };
    // Not via JSON.parse/Object.keys: integer-like keys reorder there.
    const keyOrder = [...canonicalJson(input).matchAll(/"((?:[^"\\]|\\.)*)":"/g)].map((m) =>
      JSON.parse(`"${m[1]}"`),
    );
    expect(keyOrder).toEqual(["\r", "1", "\u0080", "ö", "€", "\ud83d\ude00", "\ufb33"]);
  });

  it("is whitespace-free, nests, and refuses what it cannot canonicalise", () => {
    expect(canonicalJson({ b: [1, { z: 1, a: 2 }], a: null })).toBe(
      '{"a":null,"b":[1,{"a":2,"z":1}]}',
    );
    expect(() => canonicalJson(NaN)).toThrow();
    expect(() => canonicalJson({ a: undefined })).toThrow();
    expect(() => canonicalJson("\ud800")).toThrow();
    expect(() => canonicalJson(new Date())).toThrow();
  });
});

describe("kwrap / kmac known answers", () => {
  const K = new Uint8Array(32).map((_, i) => i);
  const iv = new Uint8Array(12).map((_, i) => 0xa0 + i);
  const aad = Buffer.from("dekimu/retired/v1|user-123|kid");
  const pt = Buffer.from("known answer plaintext");

  it("kwrap = HKDF(K, userId, wrap info), AES-256-GCM", async () => {
    const vk = await importVaultKeyRaw(K);
    const kwrap = await deriveRetiredWrapKey(vk, USER);
    const ours = new Uint8Array(
      await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: aad }, kwrap, pt),
    );
    const c = createCipheriv(
      "aes-256-gcm",
      nodeKey(K, USER, "dekimu/vault-retired-wrap/v1"),
      iv,
    );
    c.setAAD(aad);
    const theirs = Buffer.concat([c.update(pt), c.final(), c.getAuthTag()]);
    expect(hex(ours)).toBe(hex(theirs));
    expect(hex(ours)).toBe(
      "f082173d31242d09d86fdc6f149f56f9d76a9b5e83b09049af0edc64262e2525eddc24180756",
    );
  });

  it("kmac = HKDF(K, userId, mac info), HMAC-SHA-256", async () => {
    const vk = await importVaultKeyRaw(K);
    const kmac = await deriveRetiredMacKey(vk, USER);
    const ours = new Uint8Array(await crypto.subtle.sign("HMAC", kmac, pt));
    const theirs = createHmac("sha256", nodeKey(K, USER, "dekimu/vault-retired-mac/v1"))
      .update(pt)
      .digest();
    expect(hex(ours)).toBe(hex(theirs));
    expect(hex(ours)).toBe("3c2bfda3a3258f675a93548c2590343dd5662edcd1abe4deeb5e043ccd6f9744");
  });

  it("keys are separated from each other and from the user", async () => {
    expect(hex(nodeKey(K, USER, "dekimu/vault-retired-wrap/v1"))).not.toBe(
      hex(nodeKey(K, USER, "dekimu/vault-retired-mac/v1")),
    );
    expect(hex(nodeKey(K, USER, "dekimu/vault-retired-mac/v1"))).not.toBe(
      hex(nodeKey(K, "user-124", "dekimu/vault-retired-mac/v1")),
    );
  });

  it("retiredMac over a fixed keyring is a pinned value, accepted by openRetired", async () => {
    const vk = await importVaultKeyRaw(K);
    const entry: RetiredKey = {
      kid: "AAAAAAAAAAAAAAAAAAAAAA",
      publicKey: { v: "zkv1", spki: "c3BraQ" },
      wrappedVaultKey: { v: "zkv1", iv: "aXY", data: "ZGF0YQ" },
      encryptedPrivateKey: { v: "zkv1", iv: "aXY", data: "cHJpdg" },
      retiredAt: "2026-01-02T03:04:05.000Z",
    };
    const retired = [entry];
    const canon = canonicalJson(retired);
    expect(canon).toBe(
      '[{"encryptedPrivateKey":{"data":"cHJpdg","iv":"aXY","v":"zkv1"},"kid":"AAAAAAAAAAAAAAAAAAAAAA","publicKey":{"spki":"c3BraQ","v":"zkv1"},"retiredAt":"2026-01-02T03:04:05.000Z","wrappedVaultKey":{"data":"ZGF0YQ","iv":"aXY","v":"zkv1"}}]',
    );
    const mac = createHmac("sha256", nodeKey(K, USER, "dekimu/vault-retired-mac/v1"))
      .update(canon)
      .digest();
    expect(hex(mac)).toBe("2de62e8f9a6f073b052ed5626a82836bfdeea3dfcc8d4b6d501971aab8dfbdd9");
    const bundle = { retired, retiredMac: toBase64Url(mac) } as VaultBundle;
    // The MAC passes; the entry is then rejected for what it is (a fake kid).
    const err = await openRetired(bundle, vk, USER).catch((e) => e);
    expect(err).toBeInstanceOf(RetiredKeyringError);
    expect(err.code).toBe("kid_mismatch");
  });
});

describe("rekeyVault / openRetired", () => {
  let u0: RekeyUnlock;
  let b0: VaultBundle;
  let phrase0: string;
  let k0raw: Uint8Array;
  let salt1: Uint8Array;
  let r1: Awaited<ReturnType<typeof rekeyVault>>;
  let k1raw: Uint8Array;
  let u1: RekeyUnlock;
  let r2: Awaited<ReturnType<typeof rekeyVault>>;
  let k2raw: Uint8Array;

  const rawOf = async (bundle: VaultBundle, pw: string) =>
    exportVaultKeyRaw(
      await decryptVaultKey(
        bundle.encryptedVaultKey,
        await deriveKey(pw, Uint8Array.from(Buffer.from(bundle.salt, "base64url"))),
      ),
    );

  const credFor = async (pw: string, bundle: VaultBundle, salt: Uint8Array) => ({
    masterKey: await deriveKey(pw, salt),
    salt,
    masterKeyAtOldSalt: await deriveKey(pw, Uint8Array.from(Buffer.from(bundle.salt, "base64url"))),
  });

  const forge = (bundle: VaultBundle, retired: RetiredKey[], kraw: Uint8Array): VaultBundle => ({
    ...bundle,
    retired,
    retiredMac: toBase64Url(
      createHmac("sha256", nodeKey(kraw, USER, "dekimu/vault-retired-mac/v1"))
        .update(canonicalJson(retired))
        .digest(),
    ),
  });

  beforeAll(async () => {
    const p = await provisionVault(PW0);
    b0 = p.bundle;
    phrase0 = p.recoveryPhrase.phrase;
    const res = await unlockVault(PW0, b0);
    u0 = { bundle: b0, userId: USER, ...res };
    k0raw = await exportVaultKeyRaw(res.vaultKey);

    salt1 = generateSalt();
    r1 = await rekeyVault(u0, await credFor(PW1, b0, salt1));
    k1raw = await rawOf(r1.bundle, PW1);

    const res1 = await unlockVault(PW1, r1.bundle);
    u1 = { bundle: r1.bundle, userId: USER, ...res1 };
    const salt2 = generateSalt();
    r2 = await rekeyVault(
      u1,
      await credFor(PW2, r1.bundle, salt2),
      { leaked: true },
    );
    k2raw = await rawOf(r2.bundle, PW2);
  }, 120_000);

  it("a bundle without a keyring opens to an empty map", async () => {
    expect((await openRetired(b0, u0.vaultKey, USER)).size).toBe(0);
  });

  it("sets v3 fields and keeps the pre-v3 shape otherwise", () => {
    const b = r1.bundle;
    expect(b.generation).toBe(1);
    expect(typeof b.rekeyedAt).toBe("string");
    expect(b.retired).toHaveLength(1);
    expect(typeof b.retiredMac).toBe("string");
    expect(b.salt).toBe(toBase64Url(salt1));
    expect(b.salt).not.toBe(b0.salt);
    expect(b.publicKey.spki).not.toBe(b0.publicKey.spki);
    expect(r1.warnings).toEqual([]);
    expect(b0.generation).toBeUndefined();
  });

  it("round trip: every retired entry opens with the old key material", async () => {
    const u1k = await unlockVault(PW1, r1.bundle);
    const map = await openRetired(r1.bundle, u1k.vaultKey, USER);
    expect([...map.keys()]).toEqual([r1.bundle.retired![0]!.kid]);
    const { priv, pdk } = map.get(r1.bundle.retired![0]!.kid)!;
    expect(await exportPrivateKeyPkcs8(priv)).toBe(await exportPrivateKeyPkcs8(u0.privateKey));
    // pdk derived from K0 decrypts what the original pdk(K0) encrypted.
    const orig = await derivePersonalDataKey(u0.vaultKey, USER);
    const iv = new Uint8Array(12);
    const ct = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, orig.key, Buffer.from("old blob"));
    const back = await crypto.subtle.decrypt({ name: "AES-GCM", iv }, pdk.key, ct);
    expect(Buffer.from(back).toString()).toBe("old blob");
    expect(pdk.scope).toBe(`u:${USER}`);
  });

  it("round trip: a retired entry returns the old vault key, not the current one", async () => {
    const u1k = await unlockVault(PW1, r1.bundle);
    const entry = (await openRetired(r1.bundle, u1k.vaultKey, USER)).get(r1.bundle.retired![0]!.kid)!;
    expect(hex(await exportVaultKeyRaw(entry.vaultKey))).toBe(hex(k0raw));
    expect(hex(await exportVaultKeyRaw(entry.vaultKey))).not.toBe(hex(k1raw));
  });

  it("wrappedVaultKey is K_old under kwrap(K1) with the documented AAD", async () => {
    const e = r1.bundle.retired![0]!;
    const { createDecipheriv } = await import("node:crypto");
    const raw = Buffer.from(e.wrappedVaultKey.data, "base64url");
    const d = createDecipheriv(
      "aes-256-gcm",
      nodeKey(k1raw, USER, "dekimu/vault-retired-wrap/v1"),
      Buffer.from(e.wrappedVaultKey.iv, "base64url"),
    );
    d.setAAD(Buffer.from(`dekimu/retired/v1|${USER}|${e.kid}`));
    d.setAuthTag(raw.subarray(raw.length - 16));
    const pt = Buffer.concat([d.update(raw.subarray(0, raw.length - 16)), d.final()]);
    expect(hex(pt)).toBe(hex(k0raw));
    // old pair carried verbatim
    expect(e.publicKey).toEqual(b0.publicKey);
    expect(e.encryptedPrivateKey).toEqual(b0.encryptedPrivateKey);
  });

  it("retiredMac = HMAC(kmac(K1), JCS(retired)), independently recomputed", () => {
    const mac = createHmac("sha256", nodeKey(k1raw, USER, "dekimu/vault-retired-mac/v1"))
      .update(canonicalJson(r1.bundle.retired))
      .digest();
    expect(r1.bundle.retiredMac).toBe(toBase64Url(mac));
  });

  it("the new phrase decodes to K1 in full; the old phrase and password no longer unlock", async () => {
    const recovered = await exportVaultKeyRaw(await recoverVaultKey(r1.phrase.phrase));
    expect(hex(recovered)).toBe(hex(k1raw));
    expect(r1.phrase.words).toHaveLength(24);
    const viaPhrase = await unlockVaultWithRecovery(r1.phrase.phrase, r1.bundle);
    expect(hex(await exportVaultKeyRaw(viaPhrase.vaultKey))).toBe(hex(k1raw));
    expect(hex(k1raw)).not.toBe(hex(k0raw));
    await expect(unlockVaultWithRecovery(phrase0, r1.bundle)).rejects.toBeDefined();
    await expect(unlockVault(PW0, r1.bundle)).rejects.toBeDefined();
    const u = await unlockVault(PW1, r1.bundle);
    expect(await exportPrivateKeyPkcs8(u.privateKey)).toBe(await exportPrivateKeyPkcs8(r1.priv));
  });

  it("second re-key re-wraps prior entries and keeps the retired pair byte-identical", async () => {
    const [a, b] = r2.bundle.retired!;
    const first = r1.bundle.retired![0]!;
    expect(r2.bundle.retired).toHaveLength(2);
    expect(r2.bundle.generation).toBe(2);
    expect(r2.warnings).toEqual(["second_retired_generation"]);
    expect(a!.kid).toBe(first.kid);
    expect(a!.publicKey).toEqual(first.publicKey);
    expect(a!.encryptedPrivateKey).toEqual(first.encryptedPrivateKey);
    expect(a!.retiredAt).toBe(first.retiredAt);
    expect(a!.wrappedVaultKey).not.toEqual(first.wrappedVaultKey);
    // last entry = the stored current pair of B1, byte-identical
    expect(b!.publicKey).toEqual(r1.bundle.publicKey);
    expect(b!.encryptedPrivateKey).toEqual(r1.bundle.encryptedPrivateKey);
    expect(b!.kid).not.toBe(a!.kid);

    const u2 = await unlockVault(PW2, r2.bundle);
    const map = await openRetired(r2.bundle, u2.vaultKey, USER);
    expect([...map.keys()]).toEqual([a!.kid, b!.kid]);
    // generation-0 key still reachable through the re-wrapped entry
    expect(await exportPrivateKeyPkcs8(map.get(a!.kid)!.priv)).toBe(
      await exportPrivateKeyPkcs8(u0.privateKey),
    );
    expect(hex(k2raw)).not.toBe(hex(k1raw));
  });

  it("enforces the retired cap", async () => {
    const s = generateSalt();
    const cred = await credFor("another password", r1.bundle, s);
    // already one retired, no leak flag
    await expect(rekeyVault(u1, cred)).rejects.toMatchObject({ code: "cap_exceeded" });
    // already two retired, even with the leak flag
    const u2 = { bundle: r2.bundle, userId: USER, ...(await unlockVault(PW2, r2.bundle)) };
    await expect(rekeyVault(u2, cred, { leaked: true })).rejects.toMatchObject({
      code: "cap_exceeded",
    });
  });

  it("refuses a new keypair whose kid is current or already retired", async () => {
    const s = generateSalt();
    const cred = await credFor("yet another password", r1.bundle, s);
    await expect(
      rekeyVault(u0, cred, { keypair: { privateKey: u0.privateKey, publicKey: u0.publicKey } }),
    ).rejects.toMatchObject({ code: "kid_reused" });
    // the first pair is retired in B1; offering it again is refused
    await expect(
      rekeyVault(u1, cred, {
        leaked: true,
        keypair: { privateKey: u0.privateKey, publicKey: u0.publicKey },
      }),
    ).rejects.toMatchObject({ code: "kid_reused" });
  });

  it("refuses a credential that still opens the current bundle", async () => {
    const old = Uint8Array.from(Buffer.from(b0.salt, "base64url"));
    // the old password re-typed, with a fresh salt: masterKey differs, masterKeyAtOldSalt opens B0
    const retyped = await credFor(PW0, b0, generateSalt());
    await expect(rekeyVault(u0, retyped)).rejects.toMatchObject({ code: "credential_unchanged" });
    // same salt
    await expect(rekeyVault(u0, { ...retyped, salt: old })).rejects.toMatchObject({
      code: "credential_unchanged",
    });
    // short salt
    await expect(
      rekeyVault(u0, { ...(await credFor("a different password", b0, new Uint8Array(4))) }),
    ).rejects.toBeInstanceOf(RekeyError);
  });

  it("refuses a vault key that does not belong to the bundle (first re-key)", async () => {
    const wrong = await generateVaultKey();
    const s = generateSalt();
    await expect(
      rekeyVault({ ...u0, vaultKey: wrong }, await credFor("fresh password", b0, s)),
    ).rejects.toMatchObject({ code: "bad_input" });
  });

  it("refuses a stored generation that is not a non-negative safe integer", async () => {
    const s = generateSalt();
    const cred = await credFor("fresh password", b0, s);
    for (const g of ["3", -1, 1.5, NaN, 2 ** 53, null]) {
      await expect(
        rekeyVault({ ...u0, bundle: { ...b0, generation: g as unknown as number } }, cred),
      ).rejects.toMatchObject({ code: "bad_input" });
    }
  });

  it("refuses a supplied keypair whose halves do not match", async () => {
    const s = generateSalt();
    await expect(
      rekeyVault(u0, await credFor("fresh password", b0, s), {
        keypair: { privateKey: u0.privateKey, publicKey: r1.pub },
      }),
    ).rejects.toMatchObject({ code: "bad_input" });
  });

  describe("keyring integrity", () => {
    const code = (p: Promise<unknown>) =>
      p.then(
        () => "ok",
        (e) => (e instanceof RetiredKeyringError ? e.code : `other:${e}`),
      );
    let K2: CryptoKey;
    beforeAll(async () => {
      K2 = (await unlockVault(PW2, r2.bundle)).vaultKey;
    });

    it("accepts the untouched bundle", async () => {
      expect(await code(openRetired(r2.bundle, K2, USER))).toBe("ok");
    });

    it("fails on truncation (to one entry, and to none)", async () => {
      const [a] = r2.bundle.retired!;
      expect(await code(openRetired({ ...r2.bundle, retired: [a!] }, K2, USER))).toBe("mac_invalid");
      expect(await code(openRetired({ ...r2.bundle, retired: [] }, K2, USER))).toBe("mac_invalid");
    });

    it("fails on reordering", async () => {
      const [a, b] = r2.bundle.retired!;
      expect(await code(openRetired({ ...r2.bundle, retired: [b!, a!] }, K2, USER))).toBe("mac_invalid");
    });

    it("fails on tampering with any field of an entry", async () => {
      const [a, b] = r2.bundle.retired!;
      const variants: RetiredKey[] = [
        { ...a!, retiredAt: "2030-01-01T00:00:00.000Z" },
        { ...a!, kid: "AAAAAAAAAAAAAAAAAAAAAA" },
        { ...a!, wrappedVaultKey: { ...a!.wrappedVaultKey, data: a!.wrappedVaultKey.data.slice(1) + "A" } },
        { ...a!, encryptedPrivateKey: { ...a!.encryptedPrivateKey, iv: b!.encryptedPrivateKey.iv } },
        { ...a!, publicKey: b!.publicKey },
      ];
      for (const v of variants) {
        expect(await code(openRetired({ ...r2.bundle, retired: [v, b!] }, K2, USER))).toBe("mac_invalid");
      }
    });

    it("fails on a tampered, malformed or missing MAC, and a wrong key or user", async () => {
      const mac = r2.bundle.retiredMac!;
      const flipped = (mac[0] === "A" ? "B" : "A") + mac.slice(1);
      expect(await code(openRetired({ ...r2.bundle, retiredMac: flipped }, K2, USER))).toBe("mac_invalid");
      expect(await code(openRetired({ ...r2.bundle, retiredMac: "!!" }, K2, USER))).toBe("mac_invalid");
      expect(await code(openRetired({ ...r2.bundle, retiredMac: undefined }, K2, USER))).toBe("mac_missing");
      expect(await code(openRetired({ ...r2.bundle, retiredMac: "" }, K2, USER))).toBe("mac_missing");
      expect(await code(openRetired(r2.bundle, u1.vaultKey, USER))).toBe("mac_invalid");
      expect(await code(openRetired(r2.bundle, K2, "someone-else"))).toBe("mac_invalid");
    });

    it("fails when the keyring is stripped but its MAC stays", async () => {
      expect(await code(openRetired({ ...r2.bundle, retired: undefined }, K2, USER))).toBe("retired_missing");
    });

    it("AAD mismatch: an entry's wrap moved to another kid fails even with a valid MAC", async () => {
      const [a, b] = r2.bundle.retired!;
      const swapped = [
        { ...a!, wrappedVaultKey: b!.wrappedVaultKey },
        { ...b!, wrappedVaultKey: a!.wrappedVaultKey },
      ];
      expect(await code(openRetired(forge(r2.bundle, swapped, k2raw), K2, USER))).toBe("unwrap_failed");
    });

    it("AAD mismatch: a keyring wrapped for another user fails even with a valid MAC", async () => {
      // Re-MAC for USER but entries were wrapped under a different user's kwrap
      const otherWrap = await deriveRetiredWrapKey(K2, "someone-else");
      const [a, b] = r2.bundle.retired!;
      const iv = new Uint8Array(12);
      const ct = new Uint8Array(
        await crypto.subtle.encrypt(
          {
            name: "AES-GCM",
            iv,
            additionalData: Buffer.from(`dekimu/retired/v1|someone-else|${b!.kid}`),
          },
          otherWrap,
          k1raw,
        ),
      );
      const moved = [a!, { ...b!, wrappedVaultKey: { v: "zkv1" as const, iv: toBase64Url(iv), data: toBase64Url(ct) } }];
      expect(await code(openRetired(forge(r2.bundle, moved, k2raw), K2, USER))).toBe("unwrap_failed");
    });

    it("a public-key binding failure is a RetiredKeyringError, not a raw mismatch", async () => {
      const [a, b] = r2.bundle.retired!;
      // entry a's private key presented under entry b's (valid, kid-consistent) public key
      const kwrap = await deriveRetiredWrapKey(K2, USER);
      const iv = new Uint8Array(12);
      const ct = new Uint8Array(
        await crypto.subtle.encrypt(
          { name: "AES-GCM", iv, additionalData: Buffer.from(`dekimu/retired/v1|${USER}|${b!.kid}`) },
          kwrap,
          k0raw,
        ),
      );
      const forged: RetiredKey = {
        kid: b!.kid,
        publicKey: b!.publicKey,
        wrappedVaultKey: { v: "zkv1", iv: toBase64Url(iv), data: toBase64Url(ct) },
        encryptedPrivateKey: a!.encryptedPrivateKey,
        retiredAt: a!.retiredAt,
      };
      expect(await code(openRetired(forge(r2.bundle, [forged], k2raw), K2, USER))).toBe("private_key_invalid");
    });

    it("a duplicate kid is refused", async () => {
      const [a] = r2.bundle.retired!;
      expect(await code(openRetired(forge(r2.bundle, [a!, a!], k2raw), K2, USER))).toBe("duplicate_kid");
    });
  });
});
