import { describe, it, expect, beforeAll } from "vitest";
import { createHash } from "node:crypto";
import {
  generateKeypair,
  exportPrivateKeyPkcs8,
  computeKidForKey,
  encodeWorkspaceWrap,
  decodeWorkspaceWrap,
  encodeWorkspaceWrapV3,
  decodeWorkspaceWrapV3,
  rotateWorkspaceWrap,
  kidOfPrivatePkcs8,
  wskCommit,
  WrapCapError,
  VaultKeyMismatchError,
  WRAP_PRIV_SOFT_CAP,
  WRAP_PRIV_HARD_CAP,
  WRAP_KEYRING_MAX,
} from "../src/vault/index.js";
import type { WorkspaceKeyringEntry } from "../src/vault/index.js";
import { toBase64Url } from "../src/vault/encoding.js";

const wskOf = (n: number): Uint8Array => new Uint8Array(32).fill(n);
const kidLike = (n: number): string => toBase64Url(new Uint8Array(16).fill(n));

describe("wrap v3 codec", () => {
  let priv0: string;
  let priv1: string;
  let kid0: string;
  let kid1: string;

  beforeAll(async () => {
    const [a, b] = await Promise.all([generateKeypair(), generateKeypair()]);
    priv0 = await exportPrivateKeyPkcs8(a.privateKey);
    priv1 = await exportPrivateKeyPkcs8(b.privateKey);
    kid0 = await computeKidForKey(a.publicKey);
    kid1 = await computeKidForKey(b.publicKey);
  }, 60_000);

  const v3 = (): Promise<string> =>
    encodeWorkspaceWrapV3({
      cur: { epoch: 2, priv: priv1, wsk: wskOf(2) },
      keyring: [
        { epoch: 1, kid: kidLike(9), wsk: wskOf(1) },
        { epoch: 0, kid: kid0, wsk: wskOf(0), priv: priv0 },
      ],
    });

  it("round-trips a keyring of wsk-only and priv-bearing entries", async () => {
    const d = await decodeWorkspaceWrapV3(await v3());
    expect(d.form).toBe("v3");
    expect(d.cur.epoch).toBe(2);
    expect(d.cur.kid).toBe(kid1);
    expect(d.cur.wsk).toEqual(wskOf(2));
    expect(d.keyring.map((k) => k.epoch)).toEqual([1, 0]);
    expect(d.keyring[0]!.priv).toBeUndefined();
    expect(d.keyring[1]!.priv).toBe(priv0);
    expect(d.keyring[1]!.wsk).toEqual(wskOf(0));
  });

  it("a keyring entry may carry priv only (a generation-1 epoch)", async () => {
    const d = await decodeWorkspaceWrapV3(
      await encodeWorkspaceWrapV3({
        cur: { epoch: 1, priv: priv1, wsk: wskOf(1) },
        keyring: [{ epoch: 0, kid: kid0, priv: priv0 }],
      }),
    );
    expect(d.keyring[0]!.wsk).toBeUndefined();
  });

  it("legacy plaintexts read as cur at epoch 0: a bare PKCS8 (gen1) and the {priv, wsk} form (wk2)", async () => {
    const bare = await decodeWorkspaceWrapV3(priv0);
    expect(bare).toMatchObject({ form: "gen1", cur: { epoch: 0, priv: priv0, kid: kid0 }, keyring: [] });
    expect(bare.cur.wsk).toBeUndefined();
    const wk2 = await decodeWorkspaceWrapV3(encodeWorkspaceWrap(priv0, wskOf(7)));
    expect(wk2).toMatchObject({ form: "wk2", cur: { epoch: 0, priv: priv0, kid: kid0 }, keyring: [] });
    expect(wk2.cur.wsk).toEqual(wskOf(7));
  });

  it("requireWsk refuses a bare PKCS8, so a replayed generation-1 wrap is not silently accepted", async () => {
    await expect(decodeWorkspaceWrapV3(priv0, { requireWsk: true })).rejects.toThrow("no wsk");
    await expect(decodeWorkspaceWrapV3(await v3(), { requireWsk: true })).resolves.toBeTruthy();
  });

  it("decodeWorkspaceWrap behaves as before: legacy forms read, a v3 plaintext is refused", async () => {
    const plain = await v3();
    expect(decodeWorkspaceWrap(priv0)).toEqual({ priv: priv0 });
    expect(decodeWorkspaceWrap(encodeWorkspaceWrap(priv0, wskOf(3))).wsk).toEqual(wskOf(3));
    expect(() => decodeWorkspaceWrap(plain)).toThrow("malformed workspace wrap");
  });

  it("kidOfPrivatePkcs8 names the key's kid and refuses junk", async () => {
    expect(await kidOfPrivatePkcs8(priv1)).toBe(kid1);
    await expect(kidOfPrivatePkcs8("not a key")).rejects.toBeInstanceOf(VaultKeyMismatchError);
    await expect(kidOfPrivatePkcs8("AAAA")).rejects.toBeInstanceOf(VaultKeyMismatchError);
  });

  it("a keyring entry whose kid is not its priv's kid is refused (control: the right kid decodes)", async () => {
    const good = JSON.parse(await v3()) as { keyring: Array<{ kid: string }> };
    await expect(decodeWorkspaceWrapV3(JSON.stringify(good))).resolves.toBeTruthy();
    good.keyring[1]!.kid = kid1;
    await expect(decodeWorkspaceWrapV3(JSON.stringify(good))).rejects.toBeInstanceOf(
      VaultKeyMismatchError,
    );
  });

  it("refuses malformed v3 shapes", async () => {
    const text = await v3();
    const base = JSON.parse(text) as Record<string, any>;
    const variant = (f: (o: Record<string, any>) => void): string => {
      const o = structuredClone(base);
      f(o);
      return JSON.stringify(o);
    };
    const cases: Record<string, string> = {
      "unknown top key": variant((o) => (o.extra = 1)),
      "unknown cur key": variant((o) => (o.cur.extra = 1)),
      "cur without wsk": variant((o) => delete o.cur.wsk),
      "cur wsk wrong length": variant((o) => (o.cur.wsk = toBase64Url(new Uint8Array(31)))),
      "non-canonical wsk": variant((o) => (o.cur.wsk = o.cur.wsk.slice(0, -1) + "B")),
      "epochs not descending": variant((o) => (o.keyring = [o.keyring[1], o.keyring[0]])),
      "keyring epoch equals cur": variant((o) => (o.keyring[0].epoch = 2)),
      "entry with neither wsk nor priv": variant((o) => delete o.keyring[0].wsk),
      "entry kid malformed": variant((o) => (o.keyring[0].kid = "short")),
      "keyring not an array": variant((o) => (o.keyring = {})),
      "negative epoch": variant((o) => (o.keyring[1].epoch = -1)),
      "unknown entry key": variant((o) => (o.keyring[0].extra = 1)),
      "wrong version": variant((o) => (o.v = 4)),
      "json array": "[]",
      "truncated": text.slice(0, 40),
    };
    for (const [name, text] of Object.entries(cases)) {
      await expect(decodeWorkspaceWrapV3(text), name).rejects.toThrow();
    }
  });

  it("refuses more than 64 entries and more than 16 carrying priv", async () => {
    const many = (n: number, withPriv: boolean): string =>
      JSON.stringify({
        v: 3,
        cur: { epoch: n, priv: priv1, wsk: toBase64Url(wskOf(200)) },
        keyring: Array.from({ length: n }, (_, k) => ({
          epoch: n - 1 - k,
          kid: kid0,
          wsk: toBase64Url(wskOf(k + 1)),
          ...(withPriv ? { priv: priv0 } : {}),
        })),
      });
    await expect(decodeWorkspaceWrapV3(many(WRAP_KEYRING_MAX + 1, false))).rejects.toThrow("malformed");
    await expect(decodeWorkspaceWrapV3(many(WRAP_PRIV_HARD_CAP + 1, true))).rejects.toThrow("malformed");
    await expect(decodeWorkspaceWrapV3(many(WRAP_PRIV_HARD_CAP, true))).resolves.toBeTruthy();
  }, 60_000);

  it("the encoder refuses what the decoder would", async () => {
    await expect(
      encodeWorkspaceWrapV3({ cur: { epoch: 1, priv: priv1, wsk: wskOf(1) }, keyring: [{ epoch: 1, kid: kid0, wsk: wskOf(0) }] }),
    ).rejects.toThrow("malformed");
    await expect(
      encodeWorkspaceWrapV3({ cur: { epoch: 1, priv: priv1, wsk: new Uint8Array(5) }, keyring: [] }),
    ).rejects.toThrow("32 bytes");
    // A keyring entry naming another key's kid is refused at encode, as at decode.
    await expect(
      encodeWorkspaceWrapV3({ cur: { epoch: 1, priv: priv1, wsk: wskOf(1) }, keyring: [{ epoch: 0, kid: kid1, priv: priv0 }] }),
    ).rejects.toBeInstanceOf(VaultKeyMismatchError);
  });
});

describe("rotateWorkspaceWrap caps", () => {
  let nextPriv: string;
  let nextKid: string;
  let small: string;

  beforeAll(async () => {
    const [a, b] = await Promise.all([
      generateKeypair(),
      crypto.subtle.generateKey(
        { name: "RSA-OAEP", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" },
        true,
        ["encrypt", "decrypt"],
      ),
    ]);
    nextPriv = await exportPrivateKeyPkcs8(a.privateKey);
    nextKid = await computeKidForKey(a.publicKey);
    small = await exportPrivateKeyPkcs8(b.privateKey);
  }, 60_000);

  const entry = (epoch: number, priv: boolean, wsk = true): WorkspaceKeyringEntry => ({
    epoch,
    kid: kidLike(epoch + 1),
    ...(wsk ? { wsk: wskOf(epoch) } : {}),
    ...(priv ? { priv: `PRIV${epoch}` } : {}),
  });
  /** A wrap at epoch `n` whose keyring holds epochs n-1…0, `priv` on the epochs `withPriv` names. */
  const wrapAt = (n: number, withPriv: (e: number) => boolean) => ({
    cur: { epoch: n, priv: "PRIVCUR", kid: kidLike(100), wsk: wskOf(n) },
    keyring: Array.from({ length: n }, (_, k) => entry(n - 1 - k, withPriv(n - 1 - k))),
  });
  const next = (n: number) => ({ epoch: n, priv: nextPriv, wsk: wskOf(77) });
  const privCount = (w: { keyring: readonly WorkspaceKeyringEntry[] }): number =>
    w.keyring.filter((k) => k.priv !== undefined).length;
  const code = (c: string) => expect.objectContaining({ code: c });

  it("the old cur becomes the newest keyring entry with its priv", async () => {
    const out = await rotateWorkspaceWrap(wrapAt(2, () => false), next(3));
    expect(out.cur).toEqual({ epoch: 3, priv: nextPriv, wsk: wskOf(77) });
    expect(out.keyring.map((k) => k.epoch)).toEqual([2, 1, 0]);
    expect(out.keyring[0]).toMatchObject({ epoch: 2, kid: kidLike(100), priv: "PRIVCUR" });
    expect(out.keyring[0]!.wsk).toEqual(wskOf(2));
  });

  it("is gapless: only the next epoch", async () => {
    await expect(rotateWorkspaceWrap(wrapAt(2, () => false), next(4))).rejects.toThrowError(WrapCapError);
    await expect(rotateWorkspaceWrap(wrapAt(2, () => false), next(2))).rejects.toThrowError(WrapCapError);
  });

  it("the new private key must be 4096-bit RSA and a kid no earlier epoch used", async () => {
    await expect(rotateWorkspaceWrap(wrapAt(2, () => false), { ...next(3), priv: small })).rejects.toBeInstanceOf(
      VaultKeyMismatchError,
    );
    const reusedCur = wrapAt(2, () => false);
    reusedCur.cur.kid = nextKid;
    await expect(rotateWorkspaceWrap(reusedCur, next(3))).rejects.toThrow(code("kid_reuse"));
    const reusedKeyring = wrapAt(2, () => false);
    reusedKeyring.keyring[1] = { ...reusedKeyring.keyring[1]!, kid: nextKid };
    await expect(rotateWorkspaceWrap(reusedKeyring, next(3))).rejects.toThrow(code("kid_reuse"));
    // Control: a fresh key passes.
    await expect(rotateWorkspaceWrap(wrapAt(2, () => false), next(3))).resolves.toBeTruthy();
  });

  it("at the soft cap an ordinary rotation is refused, one that clears a removal goes through", async () => {
    // 7 priv entries + the old cur = 8 after the rotation: fits.
    expect(privCount(await rotateWorkspaceWrap(wrapAt(7, () => true), next(8)))).toBe(8);
    // 8 + the old cur = 9: over.
    const w = wrapAt(8, () => true);
    await expect(rotateWorkspaceWrap(w, next(9))).rejects.toThrow(code("soft_cap"));
    const ok = await rotateWorkspaceWrap(w, next(9), { clearsRotationDue: true });
    expect(privCount(ok)).toBe(WRAP_PRIV_SOFT_CAP + 1);
  });

  it("drops priv only from the epochs the caller names, and only where a wsk stays", async () => {
    const w = wrapAt(8, () => true);
    // Nothing is dropped on its own: without a list the soft cap refuses.
    await expect(rotateWorkspaceWrap(w, next(9))).rejects.toThrow(code("soft_cap"));
    const out = await rotateWorkspaceWrap(w, next(9), { dropPrivEpochs: [0] });
    expect(privCount(out)).toBe(WRAP_PRIV_SOFT_CAP);
    expect(out.keyring.find((k) => k.epoch === 0)!.priv).toBeUndefined();
    expect(out.keyring.find((k) => k.epoch === 3)!.priv).toBe("PRIV3");
    // Its wsk stays: that is all a member blob needs.
    expect(out.keyring.find((k) => k.epoch === 0)!.wsk).toEqual(wskOf(0));
    // The demoted current epoch may be named too.
    expect((await rotateWorkspaceWrap(w, next(9), { dropPrivEpochs: [8] })).keyring[0]!.priv).toBeUndefined();
    // Not droppable: an unknown epoch, the new current epoch, one already without priv.
    for (const bad of [42, 9]) {
      await expect(rotateWorkspaceWrap(w, next(9), { dropPrivEpochs: [bad] })).rejects.toThrow(code("bad_drop"));
    }
    await expect(rotateWorkspaceWrap(wrapAt(8, (e) => e !== 2), next(9), { dropPrivEpochs: [2] })).rejects.toThrow(
      code("bad_drop"),
    );
  });

  it("a generation-1 entry (priv, no wsk) never loses its priv", async () => {
    const w = wrapAt(8, () => true);
    w.keyring[7] = entry(0, true, false);
    await expect(rotateWorkspaceWrap(w, next(9), { dropPrivEpochs: [0] })).rejects.toThrow(code("bad_drop"));
  });

  it("an urgent rotation may exceed the soft cap up to 16 priv entries, no further", async () => {
    const at15 = await rotateWorkspaceWrap(wrapAt(15, () => true), next(16), { clearsRotationDue: true });
    expect(privCount(at15)).toBe(WRAP_PRIV_HARD_CAP);
    await expect(
      rotateWorkspaceWrap(wrapAt(16, () => true), next(17), { clearsRotationDue: true }),
    ).rejects.toThrow(code("priv_cap"));
  });

  it("refuses at 64 entries whatever the priv count", async () => {
    const ok = await rotateWorkspaceWrap(wrapAt(63, () => false), next(64));
    expect(ok.keyring).toHaveLength(WRAP_KEYRING_MAX);
    await expect(
      rotateWorkspaceWrap(wrapAt(64, () => false), next(65), { clearsRotationDue: true }),
    ).rejects.toThrow(code("hard_cap"));
  });
});

describe("wskCommit", () => {
  it("is b64u(SHA-256(prefix | wsId | kid | raw wsk bytes)): independent computation and a fixed vector", async () => {
    const wsId = "ws_test";
    const kid = kidLike(5);
    const wsk = wskOf(9);
    const want = toBase64Url(
      new Uint8Array(
        createHash("sha256")
          .update(Buffer.concat([Buffer.from(`dekimu/wsk-commit/v1|${wsId}|${kid}|`, "utf8"), Buffer.from(wsk)]))
          .digest(),
      ),
    );
    expect(await wskCommit(wsId, kid, wsk)).toBe(want);
    expect(want).toBe("4lTVMMU3rqOljIS9EgZ5yuKbM7wsOJ92s2P7wP-tDP0");
  });

  it("binds every input", async () => {
    const base = await wskCommit("ws_a", kidLike(1), wskOf(1));
    expect(await wskCommit("ws_b", kidLike(1), wskOf(1))).not.toBe(base);
    expect(await wskCommit("ws_a", kidLike(2), wskOf(1))).not.toBe(base);
    expect(await wskCommit("ws_a", kidLike(1), wskOf(2))).not.toBe(base);
  });

  it("refuses malformed inputs", async () => {
    await expect(wskCommit("", kidLike(1), wskOf(1))).rejects.toThrow();
    await expect(wskCommit("ws", "short", wskOf(1))).rejects.toThrow();
    await expect(wskCommit("ws", kidLike(1), new Uint8Array(31))).rejects.toThrow();
  });
});

describe("wrap v3 hardening", () => {
  let priv0: string;
  let priv1: string;
  let kid0: string;
  let small: string;

  beforeAll(async () => {
    const [a, b, c] = await Promise.all([
      generateKeypair(),
      generateKeypair(),
      crypto.subtle.generateKey(
        { name: "RSA-OAEP", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" },
        true,
        ["encrypt", "decrypt"],
      ),
    ]);
    priv0 = await exportPrivateKeyPkcs8(a.privateKey);
    priv1 = await exportPrivateKeyPkcs8(b.privateKey);
    kid0 = await computeKidForKey(a.publicKey);
    small = await exportPrivateKeyPkcs8(c.privateKey);
  }, 60_000);

  it("a wsk reused across epochs is refused: decode, encode and rotate (control: distinct secrets pass)", async () => {
    const dup = {
      cur: { epoch: 1, priv: priv1, wsk: wskOf(5) },
      keyring: [{ epoch: 0, kid: kid0, wsk: wskOf(5), priv: priv0 }],
    };
    await expect(encodeWorkspaceWrapV3(dup)).rejects.toThrow("malformed");
    const ok = await encodeWorkspaceWrapV3({ ...dup, keyring: [{ ...dup.keyring[0]!, wsk: wskOf(6) }] });
    const text = JSON.parse(ok) as { cur: { wsk: string } };
    const forged = JSON.stringify({ ...JSON.parse(ok), keyring: [{ ...JSON.parse(ok).keyring[0], wsk: text.cur.wsk }] });
    await expect(decodeWorkspaceWrapV3(forged)).rejects.toThrow("malformed");
    await expect(decodeWorkspaceWrapV3(ok)).resolves.toBeTruthy();
    const prev = await decodeWorkspaceWrapV3(encodeWorkspaceWrap(priv0, wskOf(5)));
    await expect(rotateWorkspaceWrap(prev, { epoch: 1, priv: priv1, wsk: wskOf(5) })).rejects.toThrow(
      expect.objectContaining({ code: "wsk_reuse" }),
    );
    expect((await rotateWorkspaceWrap(prev, { epoch: 1, priv: priv1, wsk: wskOf(6) })).cur.epoch).toBe(1);
  });

  it("a PKCS8 that is not a 4096-bit RSA key is refused at decode and encode (control: a 4096-bit key passes)", async () => {
    await expect(kidOfPrivatePkcs8(small)).rejects.toBeInstanceOf(VaultKeyMismatchError);
    expect(await kidOfPrivatePkcs8(priv0)).toBe(kid0);
    await expect(decodeWorkspaceWrapV3(small)).rejects.toBeInstanceOf(VaultKeyMismatchError);
    await expect(decodeWorkspaceWrapV3(encodeWorkspaceWrap(small, wskOf(1)))).rejects.toBeInstanceOf(VaultKeyMismatchError);
    await expect(
      encodeWorkspaceWrapV3({ cur: { epoch: 1, priv: small, wsk: wskOf(1) }, keyring: [] }),
    ).rejects.toBeInstanceOf(VaultKeyMismatchError);
    await expect(
      encodeWorkspaceWrapV3({ cur: { epoch: 1, priv: priv1, wsk: wskOf(1) }, keyring: [{ epoch: 0, kid: kid0, priv: small }] }),
    ).rejects.toBeInstanceOf(VaultKeyMismatchError);
  });

  it("wskCommit refuses a wsId that is not well-formed UTF-16 (control: a well-formed non-ASCII id passes)", async () => {
    await expect(wskCommit("ws\uD800", kidLike(1), wskOf(1))).rejects.toThrow("well-formed");
    await expect(wskCommit("\uDC00ws", kidLike(1), wskOf(1))).rejects.toThrow("well-formed");
    await expect(wskCommit("", kidLike(1), wskOf(1))).rejects.toThrow();
    await expect(wskCommit("ws_é😀", kidLike(1), wskOf(1))).resolves.toMatch(/^[A-Za-z0-9_-]{43}$/);
  });
});
