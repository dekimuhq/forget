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

/**
 * Parse a wrap plaintext, legacy or generation 2. Throws on a malformed one.
 *
 * Pass `{ requireWsk: true }` for any workspace already on zkv3. A legacy wrap
 * is a bare PKCS8, and the server can replay a member's old wrap ciphertext at
 * the same kid; without this flag that replay would silently hand the client
 * generation-1 (RSA-derived) keys again. The library cannot tell a replay from
 * a workspace that has not migrated yet, so the caller has to say.
 */
export function decodeWorkspaceWrap(
  plaintext: string,
  opts?: { requireWsk?: boolean },
): WorkspaceWrapPayload {
  if (!plaintext.startsWith("{")) {
    if (opts?.requireWsk) throw new Error("workspace wrap has no wsk");
    return { priv: plaintext };
  }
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
  let wsk: Uint8Array;
  try {
    wsk = fromBase64Url(r.wsk);
  } catch {
    throw new Error("malformed workspace wrap");
  }
  if (wsk.length !== WSK_BYTES) throw new Error("malformed workspace wrap");
  return { priv: r.priv, wsk };
}
