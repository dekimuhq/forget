/**
 * JSON Canonicalization Scheme (RFC 8785) for plain JSON values.
 *
 * Scope: null, booleans, finite numbers, well-formed strings, arrays and plain
 * objects. Anything else (undefined, bigint, functions, NaN, Infinity, lone
 * surrogates) throws, so a value that cannot be canonicalised is never MACed.
 * String and number serialisation is the ECMAScript one, which is what the RFC
 * specifies; object keys are sorted by UTF-16 code units.
 */
export function canonicalJson(value: unknown): string {
  if (value === null) return "null";
  switch (typeof value) {
    case "boolean":
      return value ? "true" : "false";
    case "number":
      if (!Number.isFinite(value)) throw new TypeError("canonicalJson: non-finite number");
      return JSON.stringify(value);
    case "string":
      assertWellFormed(value);
      return JSON.stringify(value);
    case "object": {
      if (Array.isArray(value)) {
        return "[" + value.map((v) => canonicalJson(v)).join(",") + "]";
      }
      const proto = Object.getPrototypeOf(value);
      if (proto !== Object.prototype && proto !== null) {
        throw new TypeError("canonicalJson: only plain objects are supported");
      }
      const obj = value as Record<string, unknown>;
      const keys = Object.keys(obj).sort();
      const parts: string[] = [];
      for (const k of keys) {
        assertWellFormed(k);
        parts.push(JSON.stringify(k) + ":" + canonicalJson(obj[k]));
      }
      return "{" + parts.join(",") + "}";
    }
    default:
      throw new TypeError(`canonicalJson: unsupported type ${typeof value}`);
  }
}

function assertWellFormed(s: string): void {
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c >= 0xd800 && c <= 0xdbff) {
      const d = s.charCodeAt(i + 1);
      if (!(d >= 0xdc00 && d <= 0xdfff)) throw new TypeError("canonicalJson: lone surrogate");
      i++;
    } else if (c >= 0xdc00 && c <= 0xdfff) {
      throw new TypeError("canonicalJson: lone surrogate");
    }
  }
}
