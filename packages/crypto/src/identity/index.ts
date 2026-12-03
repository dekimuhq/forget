/**
 * @dekimuhq/crypto/identity — identity keys derived from the vault key, and
 * the signed statement chain that names them. Opt-in: nothing in `./vault`
 * calls into this module.
 */

export {
  webCryptoEd25519,
  hasWebCryptoEd25519,
  ed25519FromNoble,
} from "./ed25519.js";
export type {
  Ed25519Provider,
  Ed25519KeyHandle,
  NobleEd25519Like,
} from "./ed25519.js";

export {
  deriveIdentityKey,
  identityFingerprint,
  homeCommitment,
  idStatementHash,
  createIdStatement,
  signSuccession,
  verifyIdentity,
  IdentityKeyError,
  ID_INFO,
  ID_STMT_VERSION,
  ID_CHAIN_MAX,
} from "./identity.js";
export type {
  IdentityKey,
  IdStatement,
  IdSuccession,
  IdentityErrorCode,
  CreateIdStatementInput,
  VerifyIdentityOptions,
  IdentityVerification,
  IdentityPin,
} from "./identity.js";

export { jcs } from "./jcs.js";
