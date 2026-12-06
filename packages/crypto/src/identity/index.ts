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
  verifyMemberStatement,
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
  MemberIdentityPin,
  MemberIdentityChange,
  MemberStatementVerification,
  VerifyMemberStatementOptions,
} from "./identity.js";

export {
  verifyWsLog,
  createWsLogEntry,
  wsLogEntryHash,
  userRef,
  wrapHash,
  bindProof,
  safetyNumber,
  WsLogError,
  WSLOG_VERSION,
  WSLOG_MAX,
} from "./wslog.js";
export type {
  WsLogEntry,
  WsLogEntryType,
  WsLogMemberRecord,
  WsLogErrorCode,
  WsLogSelf,
  WsLogPin,
  IdHistoryItem,
  VerifyWsLogOptions,
  WsMemberStatus,
  WsLogMember,
  WsLogVerification,
  WsLogEpoch,
  WsLogPending,
  WsLogLeakedPredecessor,
  CreateWsLogEntryInput,
} from "./wslog.js";

export {
  verifyWrapAgainstLog,
  planRotation,
  planRewrap,
  vouchedUrefs,
  rotationCorroboration,
} from "./wsrotation.js";
export type {
  RosterState,
  RosterMember,
  HeldBackReason,
  PlannedWrap,
  RotationPlan,
  PlanRefusal,
  PlanResult,
  PlanInput,
  RotationCorroboration,
} from "./wsrotation.js";

export { jcs } from "./jcs.js";
