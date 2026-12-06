import { wskCommit } from "../vault/wrap.js";
import type { DecodedWorkspaceWrap } from "../vault/wrap.js";
import { identityFingerprint } from "./identity.js";
import { WsLogError } from "./wslog.js";
import type { WsLogEntry, WsLogMember, WsLogVerification } from "./wslog.js";


function mismatch(note: string): never {
  throw new WsLogError("wrap_mismatch", `workspace log check failed: wrap_mismatch (${note})`);
}

// ── A wrap against the log ────────────────────────────────────────

/**
 * Check a decoded workspace wrap against a verified key log: the wrap's current
 * epoch is the log's, every epoch it carries is one the log recorded under the
 * same kid, its keyring is exactly the epochs the log's latest wrap set names,
 * and every `wsk` matches the commitment the log holds for its epoch. An epoch
 * with a commitment must carry its `wsk` (a wrap without it is a downgrade to
 * the key-derived generation), and an epoch without one must not carry a `wsk`
 * nobody can check. Throws WsLogError `wrap_mismatch`.
 *
 * The wrap must be the one the log names for this member: compare its stored
 * bytes with wrapHash separately. A log with a `pending` entry is judged at its
 * last applied epoch.
 */
export async function verifyWrapAgainstLog(
  wrap: DecodedWorkspaceWrap,
  log: WsLogVerification,
): Promise<void> {
  if (log.state !== "verified") mismatch("no verified log");
  const byEpoch = new Map(log.epochs.map((x) => [x.epoch, x]));
  if (wrap.cur.epoch !== log.epoch) mismatch("current epoch is not the log's");
  const want = log.keyringEpochs;
  if (wrap.keyring.length !== want.length || wrap.keyring.some((k, i) => k.epoch !== want[i])) {
    mismatch("keyring epochs differ from the log's");
  }
  const check = async (
    epoch: number,
    kid: string,
    wsk: Uint8Array | undefined,
  ): Promise<void> => {
    const rec = byEpoch.get(epoch);
    if (!rec) mismatch(`epoch ${epoch} is not in the log`);
    if (rec.wsPubKid !== kid) mismatch(`epoch ${epoch} names another key`);
    if (rec.wskCommit === null) {
      if (wsk !== undefined) mismatch(`epoch ${epoch} secret has no recorded commitment`);
      return;
    }
    if (wsk === undefined) mismatch(`epoch ${epoch} secret missing`);
    if ((await wskCommit(log.wsId, kid, wsk)) !== rec.wskCommit) {
      mismatch(`epoch ${epoch} secret does not match its commitment`);
    }
  };
  await check(wrap.cur.epoch, wrap.cur.kid, wrap.cur.wsk);
  for (const k of wrap.keyring) await check(k.epoch, k.kid, k.wsk);
}

// ── Who rotates, and to whom ──────────────────────────────────────

/** What this device knows of a roster member. */
export type RosterState =
  /** Pinned here, and the idFp and encryption kid match what the roster shows. */
  | "pinned"
  /** Never pinned on this device. */
  | "first_contact"
  /** The member's key changed and the change is not accepted (D8 open). */
  | "key_changed"
  /** The member reset their vault without the phrase: their wrap cannot be opened. */
  | "stale";

export interface RosterMember {
  uref: string;
  /** The identity the roster currently shows for the member; null when it shows none. */
  idFp: string | null;
  /** kid of the encryption key a new wrap would be written to. */
  encKid: string;
  state: RosterState;
}

export type HeldBackReason =
  | "first_contact"
  /** Leaked mode: not vouched by the log or a local pin, and not confirmed by name. */
  | "unvouched"
  | "key_changed"
  | "stale"
  /** Left out by an earlier rotation and not re-granted since. */
  | "held_before"
  /** A logged keyholder the roster no longer shows (a rewrap cannot drop them). */
  | "not_on_roster";

/** A wrap to write. The caller adds `wrapHash` once the wrap exists. */
export interface PlannedWrap {
  uref: string;
  idFp: string | null;
  encKid: string;
}

export interface RotationPlan {
  wraps: PlannedWrap[];
  heldBack: Array<{ uref: string; reason: HeldBackReason }>;
  /** Urefs to drop: removed members, absent keyholders the caller confirmed, wrap-index entries nobody logged. */
  removed: string[];
  /** Roster members the log does not list: they join through an `add` afterwards, never through a rotate. */
  notLogged: string[];
}

export type PlanRefusal =
  /** No log yet: a `migrated` entry has to come first. */
  | { code: "unlogged_workspace"; fallback: "migrated_first" }
  /** Leaked mode never authors a `migrated` entry: re-grant in the same epoch instead. */
  | { code: "leaked_unlogged_workspace"; fallback: "self_regrant" }
  /** The log has an entry waiting for an identity acceptance. */
  | { code: "pending_identity_change" }
  /** The signer holds no current wrap in the log. */
  | { code: "signer_not_keyholder" }
  /** Logged keyholders the roster no longer shows, with no admin `remove` entry and no confirmation. */
  | { code: "unconfirmed_absent"; urefs: string[] };

export type PlanResult = { ok: true; plan: RotationPlan } | { ok: false; refusal: PlanRefusal };

export interface PlanInput {
  /** Leaked mode holds back everyone it cannot vouch for. */
  mode: "ordinary" | "leaked";
  /** Your verified view of the log. */
  log: WsLogVerification;
  /** You: always wrapped. In leaked mode `idFp` is your NEW identity. */
  self: { uref: string; idFp: string | null; encKid: string };
  roster: readonly RosterMember[];
  /** Urefs that hold a wrap on the server (its index). */
  wrapIndex?: readonly string[];
  /** Leaked mode: members the log vouches for or a local pin names (see vouchedUrefs). */
  vouched?: ReadonlySet<string>;
  /** Members the user confirmed by name and safety number (leaked mode: lets an unvouched or first-contact member through). */
  confirmed?: ReadonlySet<string>;
  /** Logged keyholders the roster no longer shows that the user confirmed are gone. */
  confirmedAbsent?: ReadonlySet<string>;
}

function plan(kind: "rotate" | "rewrap", input: PlanInput): PlanResult {
  const log = input.log;
  const refuse = (refusal: PlanRefusal): PlanResult => ({ ok: false, refusal });
  if (log.state !== "verified") {
    return refuse(
      input.mode === "leaked"
        ? { code: "leaked_unlogged_workspace", fallback: "self_regrant" }
        : { code: "unlogged_workspace", fallback: "migrated_first" },
    );
  }
  if (log.pending) return refuse({ code: "pending_identity_change" });
  const me = log.members.find((m) => m.uref === input.self.uref);
  if (!me || me.held || me.removed) return refuse({ code: "signer_not_keyholder" });

  const roster = new Map(input.roster.map((r) => [r.uref, r]));
  const vouched = input.vouched ?? new Set<string>();
  const confirmed = input.confirmed ?? new Set<string>();
  const out: RotationPlan = { wraps: [], heldBack: [], removed: [], notLogged: [] };
  const unconfirmed: string[] = [];
  const hold = (uref: string, reason: HeldBackReason): void => {
    out.heldBack.push({ uref, reason });
  };

  for (const h of log.members as readonly WsLogMember[]) {
    if (h.removed) {
      out.removed.push(h.uref);
      continue;
    }
    if (h.uref === input.self.uref) {
      out.wraps.push({ uref: h.uref, idFp: input.self.idFp, encKid: input.self.encKid });
      continue;
    }
    const r = roster.get(h.uref);
    if (!r) {
      if (kind === "rewrap") hold(h.uref, "not_on_roster");
      else if (input.confirmedAbsent?.has(h.uref)) out.removed.push(h.uref);
      else unconfirmed.push(h.uref);
      continue;
    }
    if (h.held) hold(h.uref, "held_before");
    else if (r.state === "key_changed") hold(h.uref, "key_changed");
    else if (r.state === "stale") hold(h.uref, "stale");
    else if (r.idFp !== null && h.idFp !== null && r.idFp !== h.idFp) hold(h.uref, "key_changed");
    else {
      const firstContact = r.state === "first_contact" || r.idFp === null;
      const leaked = input.mode === "leaked";
      if (leaked && !confirmed.has(h.uref) && (firstContact || !vouched.has(h.uref))) {
        hold(h.uref, firstContact ? "first_contact" : "unvouched");
      } else {
        out.wraps.push({ uref: h.uref, idFp: h.idFp, encKid: r.encKid });
      }
    }
  }
  const logged = new Set(log.members.map((m) => m.uref));
  for (const r of input.roster) if (!logged.has(r.uref)) out.notLogged.push(r.uref);
  for (const u of input.wrapIndex ?? []) {
    if (!roster.has(u) && !logged.has(u) && !out.removed.includes(u)) out.removed.push(u);
  }
  if (unconfirmed.length > 0) return refuse({ code: "unconfirmed_absent", urefs: unconfirmed });
  return { ok: true, plan: out };
}

/**
 * Who a rotation wraps, holds back and drops (the member-selection rules).
 * Pure: it reads your verified log view and the roster you pass, nothing else.
 *
 * - pinned and matching: wrapped; first contact or no identity: wrapped in
 *   ordinary mode, held back in leaked mode unless confirmed by name;
 * - key changed (D8 open) or stale vault: held back;
 * - wrap-index entry with no roster entry and no log record: `removed`;
 * - a logged keyholder the roster no longer shows is `removed` only when an
 *   admin's `remove` entry names them or the caller confirmed it
 *   (`confirmedAbsent`); otherwise the plan is refused with their names;
 * - roster members the log does not list are never wrapped (`notLogged`):
 *   a rotate wraps prior keyholders only;
 * - leaked mode wraps only vouched members, and an unlogged workspace is
 *   refused with the fallback to re-granting in the same epoch: leaked mode
 *   never authors a `migrated` entry.
 */
export function planRotation(input: PlanInput): PlanResult {
  return plan("rotate", input);
}

/**
 * The same selection for a rewrap (same epoch and key). A rewrap entry has no
 * `removed` list, so a logged keyholder the roster no longer shows is held
 * back (`not_on_roster`) instead of refusing the plan; `removed` then holds
 * only urefs the log never listed, for the server-side wrap index.
 */
export function planRewrap(input: PlanInput): PlanResult {
  return plan("rewrap", input);
}

/**
 * Urefs the log vouches for in leaked mode: named as a keyholder by an entry
 * signed by someone else, and not signed by the leaked identity `leakedIdFp`.
 * An entry naming its own signer proves nothing (anyone holding the leaked key
 * can invent an identity and sign as it), so self-naming does not count.
 * Combine the result with the urefs your device-local pins name.
 */
export async function vouchedUrefs(
  log: readonly WsLogEntry[],
  leakedIdFp: string,
): Promise<Set<string>> {
  const out = new Set<string>();
  for (const e of log) {
    if ((await identityFingerprint(e.signer.idPub)) === leakedIdFp) continue;
    const named = [e.member?.uref, ...(e.wraps ?? []).map((w) => w.uref)];
    for (const u of named) if (u !== undefined && u !== e.signer.uref) out.add(u);
  }
  return out;
}

export interface RotationCorroboration {
  /** Logged keyholders the roster no longer shows. */
  missing: string[];
  /** Of those, the ones an admin's `remove` entry names. */
  corroborated: string[];
  /** The rest: show these names and ask. */
  needsPrompt: string[];
  /** Rotate without a prompt: id says one is due and the log corroborates every missing name. */
  auto: boolean;
}

/**
 * Whether a rotation may start without asking. `rotationDue` (a server flag)
 * never starts one by itself: a hostile server could drop a member from the
 * roster to get them silently excluded, or raise the flag over and over to burn
 * keyring and log space. It runs unprompted only when every missing keyholder
 * is named by an admin's `remove` entry in the verified log.
 */
export function rotationCorroboration(
  log: WsLogVerification,
  rosterUrefs: readonly string[],
  rotationDue: boolean,
): RotationCorroboration {
  if (log.state !== "verified") return { missing: [], corroborated: [], needsPrompt: [], auto: false };
  const onRoster = new Set(rosterUrefs);
  const missing = log.members.filter((m) => !onRoster.has(m.uref));
  const corroborated = missing.filter((m) => m.removed).map((m) => m.uref);
  const needsPrompt = missing.filter((m) => !m.removed).map((m) => m.uref);
  return {
    missing: missing.map((m) => m.uref),
    corroborated,
    needsPrompt,
    auto: rotationDue && corroborated.length > 0 && needsPrompt.length === 0,
  };
}

