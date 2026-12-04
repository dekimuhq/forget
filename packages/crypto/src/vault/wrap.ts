import { toBase64Url, fromBase64Url } from "./encoding.js";
import { WSK_BYTES } from "./blob.js";

/** Plaintext of a workspace key wrap, after unwrapping with a member key. */
export interface WorkspaceWrapPayload {
  /** Base64url PKCS8 of the workspace RSA private key. */
  priv: string;
  /** Generation-2 workspace secret. Absent on a legacy wrap. */
  wsk?: Uint8Array;
}

const WRAP_TAG = "wk2";

/**
 * Serialise `{ priv, wsk }` for wrapping to a member. The result is JSON, which
 * a legacy payload (a bare base64url PKCS8 string) can never be: base64url has
 * no `{`, so decodeWorkspaceWrap tells the two apart by the first character.
 */
export function encodeWorkspaceWrap(priv: string, wsk: Uint8Array): string {
  if (wsk.length !== WSK_BYTES) throw new Error(`wsk must be ${WSK_BYTES} bytes`);
  return JSON.stringify({ v: WRAP_TAG, priv, wsk: toBase64Url(wsk) });
}

/** Parse a wrap plaintext, legacy or generation 2. Throws on a malformed one. */
export function decodeWorkspaceWrap(plaintext: string): WorkspaceWrapPayload {
  if (!plaintext.startsWith("{")) return { priv: plaintext };
  let o: unknown;
  try {
    o = JSON.parse(plaintext);
  } catch {
    throw new Error("malformed workspace wrap");
  }
  const r = o as { v?: unknown; priv?: unknown; wsk?: unknown };
  if (r.v !== WRAP_TAG || typeof r.priv !== "string" || typeof r.wsk !== "string") {
    throw new Error("malformed workspace wrap");
  }
  const wsk = fromBase64Url(r.wsk);
  if (wsk.length !== WSK_BYTES) throw new Error("malformed workspace wrap");
  return { priv: r.priv, wsk };
}
