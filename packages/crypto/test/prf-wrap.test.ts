import { describe, it, expect } from "vitest";
import {
  wrapWithPrf,
  unwrapWithPrf,
  derivePrfKek,
  PRF_WRAP_VERSION,
  type PrfWrapContext,
} from "../src/vault/index.js";

const prf = (b: number): Uint8Array => new Uint8Array(32).fill(b);
const ctx: PrfWrapContext = { userId: "user-1", credIdHash: "cred-a", vaultKid: "kid-1" };
const payload = new TextEncoder().encode("private key + personal data key");

describe("PRF wrap", () => {
  it("round-trips the payload", async () => {
    const wrap = await wrapWithPrf(prf(1), payload, ctx);
    expect(wrap.v).toBe(PRF_WRAP_VERSION);
    expect(await unwrapWithPrf(prf(1), wrap, ctx)).toEqual(payload);
  });

  it("uses a fresh IV per wrap", async () => {
    const a = await wrapWithPrf(prf(1), payload, ctx);
    const b = await wrapWithPrf(prf(1), payload, ctx);
    expect(a.iv).not.toBe(b.iv);
    expect(a.ct).not.toBe(b.ct);
  });

  it("a different PRF value does not open it (a wrong PRF breaks only its own wrap)", async () => {
    const wrap = await wrapWithPrf(prf(1), payload, ctx);
    await expect(unwrapWithPrf(prf(2), wrap, ctx)).rejects.toMatchObject({ name: "OperationError" });
  });

  it.each([
    ["userId", { ...ctx, userId: "user-2" }],
    ["credIdHash", { ...ctx, credIdHash: "cred-b" }],
    ["vaultKid", { ...ctx, vaultKid: "kid-2" }],
  ])("a changed %s does not open it (no replay across user, passkey or vault identity)", async (_f, other) => {
    const wrap = await wrapWithPrf(prf(1), payload, ctx);
    await expect(unwrapWithPrf(prf(1), wrap, other)).rejects.toMatchObject({ name: "OperationError" });
  });

  it("a flipped ciphertext bit fails the tag", async () => {
    const wrap = await wrapWithPrf(prf(1), payload, ctx);
    const ct = wrap.ct.startsWith("A") ? "B" + wrap.ct.slice(1) : "A" + wrap.ct.slice(1);
    await expect(unwrapWithPrf(prf(1), { ...wrap, ct }, ctx)).rejects.toBeTruthy();
  });

  it("refuses an unknown version and a malformed wrap before decrypting", async () => {
    const wrap = await wrapWithPrf(prf(1), payload, ctx);
    await expect(unwrapWithPrf(prf(1), { ...wrap, v: 2 as never }, ctx)).rejects.toThrow(/version/);
    await expect(unwrapWithPrf(prf(1), { ...wrap, iv: "AAAA" }, ctx)).rejects.toThrow(/malformed/);
  });

  it("refuses a PRF value that is not 32 bytes, and an empty context field", async () => {
    await expect(wrapWithPrf(new Uint8Array(16), payload, ctx)).rejects.toThrow(/32 bytes/);
    await expect(wrapWithPrf(prf(1), payload, { ...ctx, userId: "" })).rejects.toThrow(/userId/);
  });

  it("the KEK is non-extractable and fixed by (prf, userId, credIdHash)", async () => {
    const k1 = await derivePrfKek(prf(1), ctx);
    expect(k1.extractable).toBe(false);
    // Same inputs, same key: sealing with a fixed IV under k1 matches a second derivation.
    const k2 = await derivePrfKek(prf(1), ctx);
    const iv = new Uint8Array(12);
    const seal = async (k: CryptoKey) =>
      new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv }, k, new Uint8Array([1, 2, 3])));
    expect(await seal(k1)).toEqual(await seal(k2));
    // vaultKid is in the AAD only, not the KEK: changing it must NOT change the key.
    const k3 = await derivePrfKek(prf(1), { ...ctx, vaultKid: "kid-2" });
    expect(await seal(k3)).toEqual(await seal(k1));
    // credIdHash and userId are in the KEK.
    const k4 = await derivePrfKek(prf(1), { ...ctx, credIdHash: "cred-b" });
    expect(await seal(k4)).not.toEqual(await seal(k1));
  });
});
