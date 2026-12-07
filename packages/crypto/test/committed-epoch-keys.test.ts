import { describe, it, expect, beforeAll } from "vitest";
import {
  generateKeypair,
  computeKidForKey,
  exportPrivateKeyPkcs8,
  generateWorkspaceSecret,
  deriveWorkspaceDataKeyV2,
  deriveWorkspaceMacKeyV2,
  deriveCommittedWorkspaceDataKey,
  deriveCommittedWorkspaceMacKey,
  encryptBlob,
  decryptBlob,
  wskCommit,
  VaultKeyMismatchError,
} from "../src/vault/index.js";
import type { BlobContext } from "../src/vault/index.js";

const wsId = "ws_test";

describe("keys for an epoch that kept only its secret", () => {
  let priv: string;
  let kid: string;
  const wsk = generateWorkspaceSecret();
  let commit: string;

  beforeAll(async () => {
    const pair = await generateKeypair();
    priv = await exportPrivateKeyPkcs8(pair.privateKey);
    kid = await computeKidForKey(pair.publicKey);
    commit = await wskCommit(wsId, kid, wsk);
  }, 60_000);

  const ctx = (): BlobContext => ({
    scope: `ws:${wsId}`,
    kid,
    epoch: 0,
    purpose: "field",
    coll: "c",
    rec: "r",
    field: "f",
    ver: 1,
  });

  it("opens what the key derived with the private key wrote", async () => {
    const written = await encryptBlob("secret", await deriveWorkspaceDataKeyV2({ priv, wsk }, wsId, kid), ctx());
    const dataKey = await deriveCommittedWorkspaceDataKey({ wsk, wskCommit: commit }, wsId, kid);
    const read = await decryptBlob(written, { dataKey }, ctx());
    expect(read.plaintext).toBe("secret");
  });

  it("derives the same MAC key", async () => {
    const data = new TextEncoder().encode("x");
    const a = await deriveWorkspaceMacKeyV2({ priv, wsk }, wsId, kid);
    const b = await deriveCommittedWorkspaceMacKey({ wsk, wskCommit: commit }, wsId, kid);
    const tag = await crypto.subtle.sign("HMAC", a.key, data);
    expect(await crypto.subtle.verify("HMAC", b.key, tag, data)).toBe(true);
    expect([b.wsId, b.kid]).toEqual([wsId, kid]);
  });

  it.each([deriveCommittedWorkspaceDataKey, deriveCommittedWorkspaceMacKey])(
    "refuses anything the commitment does not cover (%o)",
    async (derive) => {
      const other = generateWorkspaceSecret();
      const bad = [
        () => derive({ wsk: other, wskCommit: commit }, wsId, kid),
        () => derive({ wsk, wskCommit: commit }, "ws_other", kid),
        () => derive({ wsk, wskCommit: commit }, wsId, "A".repeat(22)),
        () => derive({ wsk, wskCommit: null }, wsId, kid),
        () => derive({ wsk, wskCommit: "" }, wsId, kid),
      ];
      for (const p of bad) await expect(p()).rejects.toThrow(VaultKeyMismatchError);
      await expect(derive({ wsk: wsk.slice(1), wskCommit: commit }, wsId, kid)).rejects.toThrow("32 bytes");
    },
  );

  it.each([
    ["Uint8Array", () => wsk.slice()],
    ["Buffer", () => Buffer.from(wsk)],
  ])("uses the bytes it checked even if the caller changes the %s meanwhile", async (_n, make) => {
    const buf = make();
    const pending = deriveCommittedWorkspaceDataKey({ wsk: buf, wskCommit: commit }, wsId, kid);
    buf.fill(0);
    const written = await encryptBlob("s", await pending, ctx());
    const dataKey = await deriveWorkspaceDataKeyV2({ priv, wsk }, wsId, kid);
    expect((await decryptBlob(written, { dataKey }, ctx())).plaintext).toBe("s");
  });
});
