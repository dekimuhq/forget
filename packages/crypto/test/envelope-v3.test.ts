import { describe, it, expect, beforeAll } from "vitest";
import {
  generateKeypair,
  generateVaultKey,
  exportPublicKey,
  computeKid,
  encryptBlob,
  decryptBlob,
  deriveWorkspaceDataKey,
  deriveWorkspaceDataKeyV2,
  deriveWorkspaceMacKey,
  deriveWorkspaceMacKeyV2,
  derivePersonalDataKey,
  generateWorkspaceSecret,
  encodeWorkspaceWrap,
  decodeWorkspaceWrap,
  exportPrivateKeyPkcs8,
  blobAad,
  BlobContextError,
  RESERVED_HYBRID_ALG,
} from "../src/vault/index.js";
import type { BlobContext, DataKey } from "../src/vault/index.js";

/**
 * zkv3: workspace data keys come from an independent random `wsk`, not from the
 * RSA private exponent. Each negative test sits next to a positive control built
 * from the same fixture.
 */

let pair: CryptoKeyPair;
let kid: string;
let wsk: Uint8Array;
let wdk1: DataKey;
let wdk2: DataKey & { gen: 2 };
let ctx: BlobContext;

beforeAll(async () => {
  pair = await generateKeypair();
  kid = await computeKid(await exportPublicKey(pair.publicKey));
  wsk = generateWorkspaceSecret();
  wdk1 = await deriveWorkspaceDataKey(pair.privateKey, "ws1", kid);
  wdk2 = await deriveWorkspaceDataKeyV2({ priv: pair.privateKey, wsk }, "ws1", kid);
  ctx = {
    scope: "ws:ws1",
    kid,
    epoch: 1,
    purpose: "field",
    coll: "notes",
    rec: "r1",
    field: "body",
    ver: 2,
  };
});

describe("generation-2 workspace keys", () => {
  it("round-trips a member blob as zkv3 with alg dk", async () => {
    const enc = await encryptBlob("hello", wdk2, ctx);
    expect(enc.v).toBe("zkv3");
    expect(enc.alg).toBe("dk");
    const out = await decryptBlob(enc, { dataKey: wdk2 }, ctx);
    expect(out).toEqual({ plaintext: "hello", cls: "member" });
  });

  it("is independent of the RSA key: a key derived from wsk alone opens it, the d-derived key does not", async () => {
    const enc = await encryptBlob("secret", wdk2, ctx);
    // Positive control: re-derive from wsk with no RSA key in sight.
    const again = await deriveWorkspaceDataKeyV2({ priv: pair.privateKey, wsk }, "ws1", kid);
    expect((await decryptBlob(enc, { dataKey: again }, ctx)).plaintext).toBe("secret");
    // What a party who recovered the RSA private exponent (Shor on the public
    // key) can compute: the generation-1 key. It must not open zkv3, and the
    // generation check rejects it before any decryption is attempted.
    await expect(decryptBlob(enc, { dataKey: wdk1 }, ctx)).rejects.toThrow(
      BlobContextError,
    );
    // Same attack with the generation flag forged: the AES key itself differs,
    // so the GCM tag fails.
    await expect(
      decryptBlob(enc, { dataKey: { ...wdk1, gen: 2 } }, ctx),
    ).rejects.toThrow();
  });

  it("a different wsk gives a different key", async () => {
    const other = await deriveWorkspaceDataKeyV2(
      { priv: pair.privateKey, wsk: generateWorkspaceSecret() },
      "ws1",
      kid,
    );
    const enc = await encryptBlob("x", wdk2, ctx);
    await expect(decryptBlob(enc, { dataKey: other }, ctx)).rejects.toThrow();
  });

  it("keeps zkv2 and zkv3 apart in both directions", async () => {
    const v2 = await encryptBlob("old", wdk1, ctx);
    expect(v2.v).toBe("zkv2");
    expect((await decryptBlob(v2, { dataKey: wdk1 }, ctx)).plaintext).toBe("old");
    await expect(decryptBlob(v2, { dataKey: wdk2 }, ctx)).rejects.toThrow(
      BlobContextError,
    );
  });

  it("rejectV2 refuses zkv2 (and zkv1) once a scope is on zkv3", async () => {
    const v2 = await encryptBlob("old", wdk1, ctx);
    await expect(
      decryptBlob(v2, { dataKey: wdk1 }, { ...ctx, rejectV2: true }),
    ).rejects.toThrow(BlobContextError);
    const v3 = await encryptBlob("new", wdk2, ctx);
    expect(
      (await decryptBlob(v3, { dataKey: wdk2 }, { ...ctx, rejectV2: true })).plaintext,
    ).toBe("new");
  });

  it("binds the data key to scope and kid", async () => {
    await expect(
      encryptBlob("x", wdk2, { ...ctx, scope: "ws:other" }),
    ).rejects.toThrow(BlobContextError);
    await expect(encryptBlob("x", wdk2, { ...ctx, kid: "zzz" })).rejects.toThrow(
      BlobContextError,
    );
  });

  it("rejects a wsk of the wrong length", async () => {
    const priv = pair.privateKey;
    await expect(
      deriveWorkspaceDataKeyV2({ priv, wsk: new Uint8Array(31) }, "ws1", kid),
    ).rejects.toThrow();
    await expect(
      deriveWorkspaceMacKeyV2({ priv, wsk: new Uint8Array(33) }, "ws1", kid),
    ).rejects.toThrow();
  });
});

describe("a forged wrap cannot choose the key", () => {
  it("rejects a server-minted wrap: right wsk shape, wrong private key", async () => {
    const attacker = await generateKeypair();
    const serverChosen = generateWorkspaceSecret();
    // The server knows the public key, so it can mint a wrap, but not the real
    // private key: whatever priv it puts in fails the kid pin.
    await expect(
      deriveWorkspaceDataKeyV2({ priv: attacker.privateKey, wsk: serverChosen }, "ws1", kid),
    ).rejects.toThrow(/kid/);
    await expect(
      deriveWorkspaceMacKeyV2({ priv: attacker.privateKey, wsk: serverChosen }, "ws1", kid),
    ).rejects.toThrow(/kid/);
    await expect(
      deriveWorkspaceDataKeyV2({ priv: "AAAA", wsk: serverChosen }, "ws1", kid),
    ).rejects.toThrow();
    // Positive control: the real private key with the same wsk shape passes.
    await expect(
      deriveWorkspaceDataKeyV2({ priv: pair.privateKey, wsk: serverChosen }, "ws1", kid),
    ).resolves.toMatchObject({ gen: 2, scope: "ws:ws1" });
  });

  it("accepts the PKCS8 string form a member holds after unwrapping", async () => {
    const priv = await exportPrivateKeyPkcs8(pair.privateKey);
    await expect(
      deriveWorkspaceDataKeyV2({ priv, wsk }, "ws1", kid),
    ).resolves.toMatchObject({ gen: 2 });
  });
});

describe("alg is authenticated and fails closed", () => {
  it("rejects the reserved hybrid alg and unknown algs", async () => {
    const enc = await encryptBlob("x", wdk2, ctx);
    for (const alg of [RESERVED_HYBRID_ALG, "ml-kem-768", "", "rsa-oaep-4096"]) {
      const forged = { ...enc, alg } as unknown as typeof enc;
      await expect(decryptBlob(forged, { dataKey: wdk2 }, ctx)).rejects.toThrow(
        BlobContextError,
      );
    }
    // positive control
    expect((await decryptBlob(enc, { dataKey: wdk2 }, ctx)).plaintext).toBe("x");
  });

  it("alg is inside the AAD", () => {
    const a = blobAad("member", ctx, "dk");
    const b = blobAad("member", ctx);
    expect(Buffer.from(a).toString()).toContain('"alg":"dk"');
    expect(Buffer.from(a).toString()).toContain('"v":"zkv3"');
    expect(Buffer.from(b).toString()).not.toContain("alg");
    expect(Buffer.from(a).equals(Buffer.from(b))).toBe(false);
  });

  it("zkv3 inbound round-trips with alg rsa-oaep-4096 at ver 0, refused later", async () => {
    const c0 = { ...ctx, ver: 0 };
    const enc = await encryptBlob("form", pair.publicKey, c0, { v3: true });
    expect(enc.v).toBe("zkv3");
    expect(enc.alg).toBe("rsa-oaep-4096");
    const out = await decryptBlob(enc, { privateKey: pair.privateKey }, c0);
    expect(out).toEqual({ plaintext: "form", cls: "inbound" });
    await expect(
      decryptBlob({ ...enc, ver: 3 }, { privateKey: pair.privateKey }, { ...ctx, ver: 3 }),
    ).rejects.toThrow(BlobContextError);
  });

  it("an inbound blob cannot claim alg dk, a member blob cannot claim rsa", async () => {
    const c0 = { ...ctx, ver: 0 };
    const inbound = await encryptBlob("form", pair.publicKey, c0, { v3: true });
    await expect(
      decryptBlob({ ...inbound, alg: "dk" }, { privateKey: pair.privateKey }, c0),
    ).rejects.toThrow(BlobContextError);
    const member = await encryptBlob("m", wdk2, ctx);
    await expect(
      decryptBlob({ ...member, alg: "rsa-oaep-4096" }, { dataKey: wdk2 }, ctx),
    ).rejects.toThrow(BlobContextError);
  });
});

describe("personal scope generation 2", () => {
  it("writes zkv3 with the same pdk material", async () => {
    const vk = await generateVaultKey();
    const p1 = await derivePersonalDataKey(vk, "u1");
    const p2 = await derivePersonalDataKey(vk, "u1", { gen: 2 });
    const c = { ...ctx, scope: "u:u1" as const };
    const enc = await encryptBlob("mine", p2, c);
    expect(enc.v).toBe("zkv3");
    expect((await decryptBlob(enc, { dataKey: p2 }, c)).plaintext).toBe("mine");
    await expect(decryptBlob(enc, { dataKey: p1 }, c)).rejects.toThrow(BlobContextError);
  });
});

describe("wmk generation 2", () => {
  it("is independent of the RSA key and of generation 1", async () => {
    const m1 = await deriveWorkspaceMacKey(pair.privateKey, "ws1", kid);
    const m2 = await deriveWorkspaceMacKeyV2({ priv: pair.privateKey, wsk }, "ws1", kid);
    const msg = new TextEncoder().encode("entry");
    const s1 = await crypto.subtle.sign("HMAC", m1.key, msg);
    const s2 = await crypto.subtle.sign("HMAC", m2.key, msg);
    expect(Buffer.from(s1).equals(Buffer.from(s2))).toBe(false);
    expect(await crypto.subtle.verify("HMAC", m2.key, s2, msg)).toBe(true);
    expect(await crypto.subtle.verify("HMAC", m2.key, s1, msg)).toBe(false);
  });
});

describe("wrap payload", () => {
  it("round-trips { priv, wsk }", async () => {
    const priv = await exportPrivateKeyPkcs8(pair.privateKey);
    const out = decodeWorkspaceWrap(encodeWorkspaceWrap(priv, wsk));
    expect(out.priv).toBe(priv);
    expect(Buffer.from(out.wsk!).equals(Buffer.from(wsk))).toBe(true);
  });

  it("reads a legacy bare PKCS8 string as having no wsk", async () => {
    const priv = await exportPrivateKeyPkcs8(pair.privateKey);
    expect(decodeWorkspaceWrap(priv)).toEqual({ priv });
  });

  it("requireWsk refuses a replayed legacy wrap", async () => {
    const priv = await exportPrivateKeyPkcs8(pair.privateKey);
    expect(() => decodeWorkspaceWrap(priv, { requireWsk: true })).toThrow("no wsk");
    // positive control
    expect(
      decodeWorkspaceWrap(encodeWorkspaceWrap(priv, wsk), { requireWsk: true }).wsk,
    ).toBeDefined();
  });

  it("refuses malformed payloads", () => {
    expect(() => decodeWorkspaceWrap('{"v":"wk2","priv":"a","wsk":"!!!!"}')).toThrow(
      "malformed workspace wrap",
    );
    expect(() => decodeWorkspaceWrap("{")).toThrow();
    expect(() => decodeWorkspaceWrap('{"v":"wk2","priv":"a"}')).toThrow();
    expect(() => decodeWorkspaceWrap('{"v":"wk9","priv":"a","wsk":"AAAA"}')).toThrow();
    expect(() => decodeWorkspaceWrap('{"v":"wk2","priv":"a","wsk":"AAAA"}')).toThrow();
    expect(() => encodeWorkspaceWrap("p", new Uint8Array(16))).toThrow();
  });
});
