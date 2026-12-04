import { describe, it, expect, beforeAll } from "vitest";
import { hkdfSync } from "node:crypto";
import { ed25519 } from "@noble/curves/ed25519";
import {
  deriveIdentityKey,
  identityFingerprint,
  homeCommitment,
  idStatementHash,
  createIdStatement,
  signSuccession,
  verifyIdentity,
  IdentityKeyError,
  webCryptoEd25519,
  hasWebCryptoEd25519,
  ed25519FromNoble,
  jcs,
  ID_INFO,
  ID_CHAIN_MAX,
} from "../src/identity/index.js";
import type {
  IdentityKey,
  IdStatement,
  Ed25519Provider,
} from "../src/identity/index.js";
import { toBase64Url, fromBase64Url } from "../src/vault/encoding.js";

const noble = ed25519FromNoble(ed25519);
const hex = (s: string): Uint8Array => Uint8Array.from(Buffer.from(s, "hex"));
const toHex = (b: Uint8Array): string => Buffer.from(b).toString("hex");
const enc = (s: string): Uint8Array => new TextEncoder().encode(s);

async function vaultKeyFrom(raw: Uint8Array): Promise<CryptoKey> {
  return crypto.subtle.importKey("raw", raw, { name: "AES-GCM", length: 256 }, true, [
    "wrapKey",
    "unwrapKey",
  ]);
}

const KAT_K = Uint8Array.from({ length: 32 }, (_, i) => i);
const KAT_USER = "u_kat";
const KID_A = "AAAAAAAAAAAAAAAAAAAAAA";
const KID_B = "BAAAAAAAAAAAAAAAAAAAAA";

async function expectCode(p: Promise<unknown>, code: string): Promise<void> {
  const err = await p.then(
    () => null,
    (e: unknown) => e,
  );
  expect(err).toBeInstanceOf(IdentityKeyError);
  expect((err as IdentityKeyError).code).toBe(code);
}

/** Sign an arbitrary statement body with `id`, bypassing createIdStatement's checks. */
async function forge(id: IdentityKey, body: Omit<IdStatement, "sig">): Promise<IdStatement> {
  const sig = await id.sign(enc(jcs({ ...body, sig: null })));
  return { ...body, sig: toBase64Url(sig) };
}

describe("Ed25519 providers", () => {
  // RFC 8032 §7.1 TEST 1-3.
  const vectors = [
    {
      seed: "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
      pub: "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
      msg: "",
      sig: "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
    },
    {
      seed: "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
      pub: "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
      msg: "72",
      sig: "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
    },
    {
      seed: "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
      pub: "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
      msg: "af82",
      sig: "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
    },
  ];
  const providers: [string, Ed25519Provider][] = [
    ["webcrypto", webCryptoEd25519],
    ["noble", noble],
  ];

  it("WebCrypto Ed25519 is available on this engine", async () => {
    expect(await hasWebCryptoEd25519()).toBe(true);
  });

  for (const [name, p] of providers) {
    it(`${name}: RFC 8032 vectors (public key, signature, verify)`, async () => {
      for (const v of vectors) {
        const h = await p.fromSeed(hex(v.seed));
        expect(toHex(h.publicKey)).toBe(v.pub);
        expect(toHex(await h.sign(hex(v.msg)))).toBe(v.sig);
        expect(await p.verify(hex(v.pub), hex(v.msg), hex(v.sig))).toBe(true);
      }
    });

    it(`${name}: refuses a tampered message, a non-canonical S and bad lengths`, async () => {
      const v = vectors[1]!;
      const sig = hex(v.sig);
      expect(await p.verify(hex(v.pub), hex("73"), sig)).toBe(false);
      // S + L encodes the same scalar mod L; strict RFC 8032 refuses S >= L.
      const L = 2n ** 252n + 27742317777372353535851937790883648493n;
      let s = 0n;
      for (let i = 63; i >= 32; i--) s = (s << 8n) | BigInt(sig[i]!);
      s += L;
      const bad = sig.slice();
      for (let i = 32; i < 64; i++) {
        bad[i] = Number(s & 0xffn);
        s >>= 8n;
      }
      expect(await p.verify(hex(v.pub), hex(v.msg), bad)).toBe(false);
      expect(await p.verify(hex(v.pub).slice(1), hex(v.msg), sig)).toBe(false);
      expect(await p.verify(hex(v.pub), hex(v.msg), sig.slice(1))).toBe(false);
    });
  }

  it("the noble adapter copies the seed (the caller zeroes its buffer)", async () => {
    const seed = hex(vectors[1]!.seed);
    const h = await noble.fromSeed(seed);
    seed.fill(0);
    expect(toHex(await h.sign(hex("72")))).toBe(vectors[1]!.sig);
  });
});

describe("deriveIdentityKey", () => {
  it("matches an independent derivation (node:crypto HKDF + noble) and a pinned vector", async () => {
    const seed = new Uint8Array(hkdfSync("sha256", KAT_K, enc(KAT_USER), enc(ID_INFO), 32));
    const expectedPub = ed25519.getPublicKey(seed);
    const id = await deriveIdentityKey(await vaultKeyFrom(KAT_K), KAT_USER, webCryptoEd25519);
    expect(toHex(id.publicKey)).toBe(toHex(expectedPub));
    expect(id.idPub).toBe(toBase64Url(expectedPub));
    expect(id.idFp).toBe(await identityFingerprint(id.idPub));
    // Pinned so a change to the derivation can never pass unnoticed.
    expect(id.idPub).toMatchInlineSnapshot(`"o_EDe2qG5dMgRJl4oDHeQ9A0mddK5QWMF8q8fCwub4s"`);
  });

  it("same vault key and userId → same identity, with either provider", async () => {
    const k = await vaultKeyFrom(KAT_K);
    const a = await deriveIdentityKey(k, KAT_USER, webCryptoEd25519);
    const b = await deriveIdentityKey(k, KAT_USER, webCryptoEd25519);
    const c = await deriveIdentityKey(k, KAT_USER, noble);
    expect(b.idPub).toBe(a.idPub);
    expect(c.idPub).toBe(a.idPub);
    const msg = enc("same signature");
    expect(toHex(await c.sign(msg))).toBe(toHex(await a.sign(msg)));
  });

  it("a different userId or vault key gives a different identity", async () => {
    const k = await vaultKeyFrom(KAT_K);
    const a = await deriveIdentityKey(k, KAT_USER, webCryptoEd25519);
    const b = await deriveIdentityKey(k, "u_other", webCryptoEd25519);
    const other = KAT_K.slice();
    other[0] = 0xff;
    const c = await deriveIdentityKey(await vaultKeyFrom(other), KAT_USER, webCryptoEd25519);
    expect(b.idPub).not.toBe(a.idPub);
    expect(c.idPub).not.toBe(a.idPub);
  });

  it("refuses a non-extractable vault key and an empty userId", async () => {
    const k = await crypto.subtle.importKey("raw", KAT_K, "AES-GCM", false, ["encrypt"]);
    await expect(deriveIdentityKey(k, KAT_USER, webCryptoEd25519)).rejects.toThrow();
    await expect(
      deriveIdentityKey(await vaultKeyFrom(KAT_K), "", webCryptoEd25519),
    ).rejects.toThrow(/userId/);
  });
});

describe("identity chain", () => {
  let me: IdentityKey;
  let other: IdentityKey;
  let home1: string;
  let home2: string;
  const p = webCryptoEd25519;

  beforeAll(async () => {
    me = await deriveIdentityKey(await vaultKeyFrom(KAT_K), KAT_USER, p);
    const k2 = KAT_K.slice();
    k2[31] = 0xee;
    other = await deriveIdentityKey(await vaultKeyFrom(k2), KAT_USER, p);
    home1 = await homeCommitment(KAT_USER, "ws_home_1");
    home2 = await homeCommitment(KAT_USER, "ws_home_2");
  });

  async function chain3(): Promise<IdStatement[]> {
    const s0 = await createIdStatement(me, { prev: null, encKid: KID_A, homes: [] });
    const s1 = await createIdStatement(me, { prev: s0, encKid: KID_A, homes: [home1] });
    const s2 = await createIdStatement(me, { prev: s1, encKid: KID_A, homes: [home1, home2] });
    return [s0, s1, s2];
  }

  it("a valid chain verifies; the result names the head, seq and homes", async () => {
    const chain = await chain3();
    const r = await verifyIdentity(chain, { identity: me, encKid: KID_A, provider: p });
    expect(r.state).toBe("verified");
    if (r.state !== "verified") return;
    expect(r.stmtSeq).toBe(2);
    expect(r.idFp).toBe(me.idFp);
    expect(r.homes).toEqual([home1, home2]);
    expect(r.succeededFrom).toBeNull();
    expect(chain[1]!.prev).toBe(await idStatementHash(chain[0]!));
  });

  it("verifies with the noble provider too (stored JSON round trip)", async () => {
    const chain = JSON.parse(JSON.stringify(await chain3())) as unknown;
    const r = await verifyIdentity(chain, { identity: me, encKid: KID_A, provider: noble });
    expect(r.state).toBe("verified");
  });

  it("no chain and no pin → absent (caller posts stmt0)", async () => {
    for (const c of [undefined, null, []]) {
      expect(await verifyIdentity(c, { identity: me, encKid: KID_A, provider: p })).toEqual({
        state: "absent",
      });
    }
  });

  it("a chain signed by another key → wrong_identity", async () => {
    const s0 = await createIdStatement(other, { prev: null, encKid: KID_A, homes: [] });
    await expectCode(
      verifyIdentity([s0], { identity: me, encKid: KID_A, provider: p }),
      "wrong_identity",
    );
  });

  it("a statement naming my idPub but signed by another key → bad_signature", async () => {
    const body = { v: "idstmt1" as const, seq: 0, prev: null, userId: KAT_USER, idPub: me.idPub, encKid: KID_A, homes: [], at: "2026-12-03T00:00:00.000Z" };
    const forged = await forge(other, body);
    await expectCode(
      verifyIdentity([forged], { identity: me, encKid: KID_A, provider: p }),
      "bad_signature",
    );
  });

  it("an edited statement → bad_signature", async () => {
    const chain = await chain3();
    chain[2] = { ...chain[2]!, homes: [home1, home2, await homeCommitment(KAT_USER, "ws_x")] };
    await expectCode(
      verifyIdentity(chain, { identity: me, encKid: KID_A, provider: p }),
      "bad_signature",
    );
  });

  it("another user's statement → wrong_user", async () => {
    const stranger = await deriveIdentityKey(await vaultKeyFrom(KAT_K), "u_stranger", p);
    const s0 = await createIdStatement(stranger, { prev: null, encKid: KID_A, homes: [] });
    await expectCode(
      verifyIdentity([s0], { identity: me, encKid: KID_A, provider: p }),
      "wrong_user",
    );
  });

  it("a dropped or reordered statement → not_contiguous", async () => {
    const [s0, s1, s2] = await chain3();
    await expectCode(
      verifyIdentity([s0, s2], { identity: me, encKid: KID_A, provider: p }),
      "not_contiguous",
    );
    await expectCode(
      verifyIdentity([s1, s2], { identity: me, encKid: KID_A, provider: p }),
      "not_contiguous",
    );
    // Right seqs, wrong prev link: a fork of stmt1 spliced onto the real stmt0.
    const fork1 = await createIdStatement(me, { prev: s0, encKid: KID_A, homes: [home2] });
    await expectCode(
      verifyIdentity([s0, fork1, s2], { identity: me, encKid: KID_A, provider: p }),
      "not_contiguous",
    );
  });

  it("homes can only grow: verify refuses a shrink, create refuses to make one", async () => {
    const [s0, s1] = await chain3();
    const shrunk = await forge(me, {
      v: "idstmt1", seq: 2, prev: await idStatementHash(s1!), userId: KAT_USER,
      idPub: me.idPub, encKid: KID_A, homes: [], at: "2026-12-03T00:00:00.000Z",
    });
    await expectCode(
      verifyIdentity([s0, s1, shrunk], { identity: me, encKid: KID_A, provider: p }),
      "homes_shrank",
    );
    await expectCode(createIdStatement(me, { prev: s1!, encKid: KID_A, homes: [] }), "homes_shrank");
  });

  it("the last statement must name the unlocked key's kid", async () => {
    const chain = await chain3();
    await expectCode(
      verifyIdentity(chain, { identity: me, encKid: KID_B, provider: p }),
      "enc_kid_mismatch",
    );
    const s3 = await createIdStatement(me, { prev: chain[2]!, encKid: KID_B, homes: chain[2]!.homes });
    const r = await verifyIdentity([...chain, s3], { identity: me, encKid: KID_B, provider: p });
    expect(r.state).toBe("verified");
  });

  it("own pin: shorter chain or missing chain → identity_rollback; equal or longer passes", async () => {
    const chain = await chain3();
    const pinned = { idFp: me.idFp, stmtSeq: 2, headHash: await idStatementHash(chain[2]!) };
    await expectCode(
      verifyIdentity(chain.slice(0, 2), { identity: me, encKid: KID_A, provider: p, pinned }),
      "identity_rollback",
    );
    await expectCode(
      verifyIdentity(null, { identity: me, encKid: KID_A, provider: p, pinned }),
      "identity_rollback",
    );
    const r = await verifyIdentity(chain, { identity: me, encKid: KID_A, provider: p, pinned });
    expect(r.state).toBe("verified");
  });

  it("own pin: another version of the pinned statement → identity_fork; extensions of the pinned head pass", async () => {
    const [s0, s1] = await chain3();
    // Two devices append at the same head: A adds home1, B adds home2.
    const a1 = s1!;
    const b1 = await createIdStatement(me, { prev: s0!, encKid: KID_A, homes: [home2] });
    const r = await verifyIdentity([s0, a1], { identity: me, encKid: KID_A, provider: p });
    if (r.state !== "verified") throw new Error("expected verified");
    expect(r.headHash).toBe(await idStatementHash(a1));
    const pinned = { idFp: me.idFp, stmtSeq: r.stmtSeq, headHash: r.headHash };
    // The server serves B's version: same seq, valid chain, different statement.
    await expectCode(
      verifyIdentity([s0, b1], { identity: me, encKid: KID_A, provider: p, pinned }),
      "identity_fork",
    );
    const b2 = await createIdStatement(me, { prev: b1, encKid: KID_A, homes: [home2, home1] });
    await expectCode(
      verifyIdentity([s0, b1, b2], { identity: me, encKid: KID_A, provider: p, pinned }),
      "identity_fork",
    );
    // An append on top of the pinned head passes.
    const a2 = await createIdStatement(me, { prev: a1, encKid: KID_A, homes: [home1, home2] });
    const ok = await verifyIdentity([s0, a1, a2], { identity: me, encKid: KID_A, provider: p, pinned });
    expect(ok.state).toBe("verified");
  });

  it("a malformed pin is refused, never silently ignored", async () => {
    const chain = await chain3();
    const good = { idFp: me.idFp, stmtSeq: 0, headHash: await idStatementHash(chain[0]!) };
    for (const bad of [
      { ...good, stmtSeq: Number.NaN },
      { ...good, stmtSeq: -1 },
      { ...good, headHash: "x" },
      { idFp: me.idFp, stmtSeq: 0 },
    ]) {
      await expectCode(
        verifyIdentity(chain, {
          identity: me, encKid: KID_A, provider: p,
          pinned: bad as unknown as { idFp: string; stmtSeq: number; headHash: string },
        }),
        "malformed",
      );
    }
  });

  it("a pin for another identity is left to the caller (no throw)", async () => {
    const chain = await chain3();
    const pinned = { idFp: other.idFp, stmtSeq: 9, headHash: await idStatementHash(chain[0]!) };
    const r = await verifyIdentity(chain.slice(0, 1), { identity: me, encKid: KID_A, provider: p, pinned });
    expect(r.state).toBe("verified");
    expect(await verifyIdentity(null, { identity: me, encKid: KID_A, provider: p, pinned })).toEqual({
      state: "absent",
    });
  });

  it("re-key succession: stmt0 links the old identity; a forged link → bad_succession", async () => {
    const succ = await signSuccession(other, me.idPub);
    const s0 = await createIdStatement(me, { prev: null, encKid: KID_A, homes: [home1], succession: succ });
    const r = await verifyIdentity([s0], { identity: me, encKid: KID_A, provider: p });
    expect(r.state === "verified" && r.succeededFrom).toEqual({ idPub: other.idPub, idFp: other.idFp });

    // Claims `other` as predecessor but the link is signed by a third key.
    const third = await deriveIdentityKey(await vaultKeyFrom(new Uint8Array(32).fill(7)), KAT_USER, p);
    const fake = { fromIdPub: other.idPub, sig: (await signSuccession(third, me.idPub)).sig };
    const s0b = await createIdStatement(me, { prev: null, encKid: KID_A, homes: [], succession: fake });
    await expectCode(
      verifyIdentity([s0b], { identity: me, encKid: KID_A, provider: p }),
      "bad_succession",
    );

    // A link for someone else's successor does not transfer.
    const toStranger = await signSuccession(other, third.idPub);
    const s0c = await createIdStatement(me, { prev: null, encKid: KID_A, homes: [], succession: { fromIdPub: other.idPub, sig: toStranger.sig } });
    await expectCode(
      verifyIdentity([s0c], { identity: me, encKid: KID_A, provider: p }),
      "bad_succession",
    );
  });

  it("succession is refused after seq 0", async () => {
    const [s0] = await chain3();
    await expectCode(
      createIdStatement(me, { prev: s0!, encKid: KID_A, homes: [], succession: await signSuccession(other, me.idPub) }),
      "malformed",
    );
    const late = await forge(me, {
      v: "idstmt1", seq: 1, prev: await idStatementHash(s0!), userId: KAT_USER, idPub: me.idPub,
      encKid: KID_A, homes: [], succession: await signSuccession(other, me.idPub), at: "2026-12-03T00:00:00.000Z",
    });
    await expectCode(
      verifyIdentity([s0, late], { identity: me, encKid: KID_A, provider: p }),
      "bad_succession",
    );
  });

  it("malformed input: unknown key, bad types, too long", async () => {
    const [s0] = await chain3();
    await expectCode(
      verifyIdentity([{ ...s0, extra: 1 }], { identity: me, encKid: KID_A, provider: p }),
      "malformed",
    );
    await expectCode(
      verifyIdentity([{ ...s0, seq: "0" }], { identity: me, encKid: KID_A, provider: p }),
      "malformed",
    );
    await expectCode(
      verifyIdentity({ 0: s0 }, { identity: me, encKid: KID_A, provider: p }),
      "malformed",
    );
    // A lone surrogate in a stored field is IdentityKeyError, not a JCS throw.
    await expectCode(
      verifyIdentity([{ ...s0, at: "\ud800" }], { identity: me, encKid: KID_A, provider: p }),
      "malformed",
    );
    await expectCode(
      verifyIdentity(Array(ID_CHAIN_MAX + 1).fill(s0), { identity: me, encKid: KID_A, provider: p }),
      "too_long",
    );
    let prev: IdStatement | null = null;
    for (let i = 0; i < ID_CHAIN_MAX; i++) {
      prev = await createIdStatement(me, { prev, encKid: KID_A, homes: [] });
    }
    await expectCode(createIdStatement(me, { prev, encKid: KID_A, homes: [] }), "too_long");
  });
});

describe("jcs", () => {
  it("sorts keys by UTF-16 code units, no whitespace", () => {
    expect(jcs({ b: 1, a: [true, null, "x"], "é": 0, A: { z: 1, y: 2 } })).toBe(
      '{"A":{"y":2,"z":1},"a":[true,null,"x"],"b":1,"é":0}',
    );
  });

  it("refuses floats, unsafe integers, lone surrogates, undefined and non-plain objects", () => {
    expect(() => jcs(1.5)).toThrow();
    expect(() => jcs(2 ** 53)).toThrow();
    expect(() => jcs("\ud800")).toThrow();
    expect(() => jcs({ a: undefined })).toThrow();
    expect(() => jcs(new Date(0))).toThrow();
  });

  it("homeCommitment is SHA-256 over home1|userId|wsId", async () => {
    const { createHash } = await import("node:crypto");
    const want = createHash("sha256").update("home1|u1|ws1").digest("base64url");
    expect(await homeCommitment("u1", "ws1")).toBe(want);
    expect(fromBase64Url(want)).toHaveLength(32);
  });
});
