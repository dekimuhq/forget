import { describe, it, expect, beforeAll } from "vitest";
import { createHmac, hkdfSync } from "node:crypto";
import {
  generateKeypair,
  computeKidForKey,
  exportPrivateKeyPkcs8,
  deriveWorkspaceDataKey,
  deriveWorkspaceMacKey,
  VaultKeyMismatchError,
  WMK_INFO_PREFIX,
} from "../src/vault/index.js";
import { RSA_ALGORITHM } from "../src/vault/types.js";
import { fromBase64Url, toBase64Url } from "../src/vault/encoding.js";

/**
 * The workspace keys are HKDF of the private exponent `d`, while the
 * kid covers only (n, e). A key with the real public half and a foreign `d`
 * must be refused before anything is derived from it.
 */

async function pkcs8FromJwk(jwk: JsonWebKey): Promise<string> {
  const key = await crypto.subtle.importKey("jwk", jwk, RSA_ALGORITHM, true, ["decrypt"]);
  return toBase64Url(new Uint8Array(await crypto.subtle.exportKey("pkcs8", key)));
}

describe("workspace private key consistency", () => {
  let pkcs8: string;
  let kid: string;
  let jwk: JsonWebKey;
  let foreignD: string;

  beforeAll(async () => {
    const [ws, stranger] = await Promise.all([generateKeypair(), generateKeypair()]);
    pkcs8 = await exportPrivateKeyPkcs8(ws.privateKey);
    kid = await computeKidForKey(ws.publicKey);
    jwk = await crypto.subtle.exportKey("jwk", ws.privateKey);
    foreignD = (await crypto.subtle.exportKey("jwk", stranger.privateKey)).d!;
  }, 60_000);

  it("a forged-d PKCS8 (real n, e and CRT members) imports here, so only the arithmetic refuses it", async () => {
    const forged = await pkcs8FromJwk({ ...jwk, d: foreignD });
    // Control: this engine imports the forged key and its CRT round trip works.
    const handle = await crypto.subtle.importKey(
      "pkcs8", fromBase64Url(forged), RSA_ALGORITHM, false, ["decrypt"],
    );
    const pub = await crypto.subtle.importKey(
      "jwk", { kty: "RSA", n: jwk.n, e: jwk.e }, RSA_ALGORITHM, false, ["encrypt"],
    );
    const ct = await crypto.subtle.encrypt({ name: "RSA-OAEP" }, pub, new Uint8Array([7]));
    expect(new Uint8Array(await crypto.subtle.decrypt({ name: "RSA-OAEP" }, handle, ct))).toEqual(
      new Uint8Array([7]),
    );

    await expect(deriveWorkspaceDataKey(forged, "ws_1", kid)).rejects.toBeInstanceOf(
      VaultKeyMismatchError,
    );
    await expect(deriveWorkspaceMacKey(forged, "ws_1", kid)).rejects.toBeInstanceOf(
      VaultKeyMismatchError,
    );
  });

  it("a forged-d CryptoKey is refused the same way", async () => {
    const key = await crypto.subtle.importKey(
      "jwk", { ...jwk, d: foreignD }, RSA_ALGORITHM, true, ["decrypt"],
    );
    await expect(deriveWorkspaceDataKey(key, "ws_1", kid)).rejects.toBeInstanceOf(
      VaultKeyMismatchError,
    );
  });

  it("forged CRT members with the real d are refused too", async () => {
    // dp off by one, d unchanged: still not a key for (n, e).
    const dp = fromBase64Url(jwk.dp!);
    dp[dp.length - 1] ^= 1;
    // Node imports it (no consistency check at import), so derivation must refuse it.
    const key = await crypto.subtle.importKey(
      "jwk", { ...jwk, dp: toBase64Url(dp) }, RSA_ALGORITHM, true, ["decrypt"],
    );
    await expect(deriveWorkspaceDataKey(key, "ws_1", kid)).rejects.toBeInstanceOf(
      VaultKeyMismatchError,
    );
  });

  it("the real key still derives (wdk and wmk)", async () => {
    const wdk = await deriveWorkspaceDataKey(pkcs8, "ws_1", kid);
    expect(wdk.scope).toBe("ws:ws_1");
    const wmk = await deriveWorkspaceMacKey(pkcs8, "ws_1", kid);
    expect(wmk.key.extractable).toBe(false);
    expect(wmk.key.usages.sort()).toEqual(["sign", "verify"]);
  });

  it("wmk = HMAC key from HKDF(d, wsId, 'dekimu/wmk/v1|' + kid): independent node:crypto check", async () => {
    const wmk = await deriveWorkspaceMacKey(pkcs8, "ws_1", kid);
    const raw = Buffer.from(
      hkdfSync("sha256", fromBase64Url(jwk.d!), "ws_1", WMK_INFO_PREFIX + kid, 32),
    );
    const msg = new TextEncoder().encode("proof");
    const want = createHmac("sha256", raw).update(msg).digest("hex");
    const got = Buffer.from(await crypto.subtle.sign("HMAC", wmk.key, msg)).toString("hex");
    expect(got).toBe(want);
  });

  it("wmk is bound to wsId and kid", async () => {
    const msg = new TextEncoder().encode("proof");
    const a = await deriveWorkspaceMacKey(pkcs8, "ws_1", kid);
    const b = await deriveWorkspaceMacKey(pkcs8, "ws_2", kid);
    const sa = Buffer.from(await crypto.subtle.sign("HMAC", a.key, msg)).toString("hex");
    const sb = Buffer.from(await crypto.subtle.sign("HMAC", b.key, msg)).toString("hex");
    expect(sa).not.toBe(sb);
    await expect(deriveWorkspaceMacKey(pkcs8, "ws_1", "AAAAAAAAAAAAAAAAAAAAAA")).rejects.toThrow(
      /kid does not match/,
    );
  });
});
