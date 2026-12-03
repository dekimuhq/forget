/**
 * RFC 8785 (JCS) for the values the identity formats use: strings, safe
 * integers, booleans, null, arrays and plain objects. Anything else throws, so
 * no number formatting or lone-surrogate edge case reaches a signature.
 *
 * Keys sort by UTF-16 code units (Array.prototype.sort's default), strings and
 * integers serialize as JSON.stringify does, which is what RFC 8785 specifies
 * for this subset. Output must stay byte-identical across releases: signatures
 * and chain hashes are computed over it.
 */
export function jcs(value: unknown): string {
  if (value === null) return "null";
  switch (typeof value) {
    case "string":
      if (!isWellFormed(value)) throw new Error("jcs: lone surrogate in string");
      return JSON.stringify(value);
    case "number":
      if (!Number.isSafeInteger(value)) throw new Error("jcs: only safe integers");
      return JSON.stringify(value);
    case "boolean":
      return value ? "true" : "false";
    case "object": {
      if (Array.isArray(value)) return `[${value.map(jcs).join(",")}]`;
      const proto = Object.getPrototypeOf(value);
      if (proto !== Object.prototype && proto !== null) {
        throw new Error("jcs: only plain objects");
      }
      const obj = value as Record<string, unknown>;
      const keys = Object.keys(obj).sort();
      return `{${keys
        .map((k) => {
          if (!isWellFormed(k)) throw new Error("jcs: lone surrogate in key");
          if (obj[k] === undefined) throw new Error(`jcs: undefined value at ${k}`);
          return `${JSON.stringify(k)}:${jcs(obj[k])}`;
        })
        .join(",")}}`;
    }
    default:
      throw new Error(`jcs: unsupported type ${typeof value}`);
  }
}

function isWellFormed(s: string): boolean {
  return !/[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/.test(s);
}
