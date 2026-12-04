/** Version prefix for all vault wire formats. */
export const VAULT_VERSION = "zkv1" as const;

/** Version tag of the context-bound envelope (encryptBlob / decryptBlob). */
export const VAULT_VERSION_V2 = "zkv2" as const;

/**
 * Version tag of the post-quantum-ready envelope. Same layout as zkv2 plus an
 * authenticated `alg`, and workspace data keys come from an independent random
 * secret (`wsk`) instead of the RSA private exponent. See
 * deriveWorkspaceDataKeyV2.
 */
export const VAULT_VERSION_V3 = "zkv3" as const;

/**
 * Key-encapsulation / content-key discriminator carried by zkv3 blobs.
 * `dk`: member blob under a derived data key (no asymmetric step).
 * `rsa-oaep-4096`: inbound blob, content key RSA-OAEP wrapped.
 */
export const BLOB_ALGS = ["dk", "rsa-oaep-4096"] as const;
export type BlobAlg = (typeof BLOB_ALGS)[number];

/**
 * Reserved, NOT implemented: hybrid X25519 + ML-KEM-768 (both shared secrets
 * through HKDF, so breaking one half alone breaks nothing). Readers and
 * writers fail closed on it until it ships. ML-KEM alone is never admitted.
 */
export const RESERVED_HYBRID_ALG = "x25519-mlkem768-hkdf" as const;

/** PBKDF2 iteration count — OWASP 2023 recommendation for SHA-256. */
export const KDF_ITERATIONS = 600_000;

/** Salt length in bytes. */
export const SALT_BYTES = 32;

/** AES-GCM IV length in bytes. */
export const IV_BYTES = 12;

/** Key-id length in bytes — truncated SHA-256 of the SPKI public key. */
export const KID_BYTES = 16;

/** RSA modulus length in bits. */
export const RSA_MODULUS_LENGTH = 4096;

/** RSA key algorithm parameters (OAEP + SHA-256). */
export const RSA_ALGORITHM: RsaHashedKeyGenParams = {
  name: "RSA-OAEP",
  modulusLength: RSA_MODULUS_LENGTH,
  publicExponent: new Uint8Array([1, 0, 1]),
  hash: "SHA-256",
};

/** Encrypted blob stored on the server — opaque without the decryption key. */
export interface EncryptedBlob {
  /** Wire format version. */
  v: typeof VAULT_VERSION;
  /** Base64url-encoded IV. */
  iv: string;
  /** Base64url-encoded ciphertext. */
  data: string;
}

/** Encrypted content with its own wrapped content key. */
export interface EncryptedContent {
  /** Wire format version. */
  v: typeof VAULT_VERSION;
  /**
   * Recipient key id — truncated SHA-256 of the recipient's SPKI public key.
   * Absent means a user-era blob wrapped to a personal key; present means it is
   * wrapped to the workspace key with this id. Without it the two eras are
   * indistinguishable and a migration has no idempotence predicate.
   */
  kid?: string;
  /** Base64url-encoded IV used for content encryption. */
  iv: string;
  /** Base64url-encoded AES-256-GCM ciphertext. */
  data: string;
  /** Base64url-encoded content key, RSA-OAEP encrypted with the recipient's public key. */
  key: string;
}

/** Serializable public key for server storage. */
export interface ExportedPublicKey {
  /** Wire format version. */
  v: typeof VAULT_VERSION;
  /** Base64url-encoded SPKI public key. */
  spki: string;
}

/** Everything the server stores for a user's vault. */
export interface VaultBundle {
  /** Encrypted vault key (decryptable with master key derived from password). */
  encryptedVaultKey: EncryptedBlob;
  /** Encrypted RSA private key (decryptable with vault key). */
  encryptedPrivateKey: EncryptedBlob;
  /** Plaintext public key for sharing/workspace encryption. */
  publicKey: ExportedPublicKey;
  /** PBKDF2 salt — stored plaintext, unique per user. */
  salt: string;
  /**
   * Keyring of retired generations, newest last. Present only after a vault
   * re-key (see rekeyVault). Every write of a bundle must carry it through
   * byte-identical, together with `retiredMac`.
   */
  retired?: RetiredKey[];
  /**
   * base64url HMAC-SHA-256 over the canonical JSON of `retired`, keyed by
   * `kmac(vault key)`. Makes truncation or reordering of the keyring detectable
   * by the holder of the vault key.
   */
  retiredMac?: string;
  /**
   * Re-key counter, 0 (or absent) for a bundle that was never re-keyed. Held
   * by an untrusted server, so it is a hint and never an authorisation.
   */
  generation?: number;
  /** ISO-8601 time of the last re-key. */
  rekeyedAt?: string;
}

/** One retired keypair of a re-keyed vault. */
export interface RetiredKey {
  /** computeKid(publicKey) of the retired keypair. */
  kid: string;
  publicKey: ExportedPublicKey;
  /** The retired vault key, wrapped under the current vault key's retired-wrap key. */
  wrappedVaultKey: EncryptedBlob;
  /** The retired private key, carried verbatim and still under the retired vault key. */
  encryptedPrivateKey: EncryptedBlob;
  /** ISO-8601 time the pair was retired. */
  retiredAt: string;
}

/** Recovery phrase shown once at signup. */
export interface RecoveryPhrase {
  /** Ordered word list (24 words for 256-bit vault key). */
  words: readonly string[];
  /** Space-separated phrase for display. */
  phrase: string;
}

/** `ws:<workspaceId>` or `u:<userId>`. */
export type BlobScope = `ws:${string}` | `u:${string}`;

export type BlobPurpose = "field" | "file" | "backup" | "share";

/**
 * `member`: AES-256-GCM under a derived data key; only key holders can write it.
 * `inbound`: hybrid RSA-OAEP for public-key-only writers; not authenticated.
 */
export type BlobClass = "member" | "inbound";

/** Where a blob lives. Every field is bound into the AAD. */
export interface BlobContext {
  scope: BlobScope;
  /** Key id of the scope key the blob belongs to. */
  kid: string;
  /** Key epoch of the scope. */
  epoch: number;
  purpose: BlobPurpose;
  /** Collection, record id and field name the blob is stored under. */
  coll: string;
  rec: string;
  field: string;
  /** Record version; 0 for the first write. */
  ver: number;
}

/** What a reader asked for. Built by the reader, never read off the blob. */
export interface ExpectedBlobContext extends BlobContext {
  /** Refuse zkv1 blobs (set once a scope has been migrated). */
  rejectV1?: boolean;
  /** Refuse zkv1 and zkv2 blobs (set once a workspace is on `wsk`, zkv3). */
  rejectV2?: boolean;
}

/** A symmetric data key derived for one scope. */
export interface DataKey {
  /**
   * 2 = derived from `wsk` (writes zkv3). Absent = generation 1, derived from
   * the RSA private exponent (writes zkv2) and kept only so existing blobs
   * stay readable until they are re-sealed.
   */
  gen?: 2;
  scope: BlobScope;
  /** Set for workspace keys, where the kid is part of the derivation. */
  kid?: string;
  /** Non-extractable AES-256-GCM key. */
  key: CryptoKey;
}

/** Context-bound envelope. The header fields are authenticated as AAD. */
export interface EncryptedContentV2 extends BlobContext {
  v: typeof VAULT_VERSION_V2;
  cls: BlobClass;
  /** Base64url-encoded IV. */
  iv: string;
  /** Base64url-encoded AES-256-GCM ciphertext. */
  data: string;
  /** `inbound` only: base64url RSA-OAEP-wrapped content key. */
  key?: string;
}

/** zkv3 envelope: zkv2 plus an authenticated `alg`. */
export interface EncryptedContentV3 extends BlobContext {
  v: typeof VAULT_VERSION_V3;
  cls: BlobClass;
  alg: BlobAlg;
  /** Base64url-encoded IV. */
  iv: string;
  /** Base64url-encoded AES-256-GCM ciphertext. */
  data: string;
  /** `inbound` only: base64url RSA-OAEP-wrapped content key. */
  key?: string;
}
