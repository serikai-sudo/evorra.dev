import { buildOperatorEvent, createTransactionalAuditAppender } from "@mcpshield/audit";
import { slugSchema, type Database } from "@mcpshield/db";
import {
  hashPassword as scryptPassword,
  verifyTotp,
  type IdentitySigner,
  type IdentityVerifier,
  type OperatorSecretsPort,
  type PasswordHashResult,
} from "@mcpshield/identity";
import { sql } from "drizzle-orm";
import { z } from "zod";

import { openApplicationStatusToken } from "./application-status-token";
import { beginChainWrite, instantOf } from "./chain-write";
import { writeInitialPolicy } from "./initial-policy";
import { sqlStateOf } from "./sql-errors";
import { totpEnrolment, type MintedTotpEnrolment } from "./totp-enrolment";

/**
 * The first administrator of a workspace the admission pipeline provisioned, seated from the
 * applicant's status link.
 *
 * Provisioning creates a workspace and nobody in it. An invitation cannot fill it: an invitation
 * needs an inviter who is already a member and may not grant `admin`. The applicant holds exactly
 * one thing, the signed status link, so the link is the key: on an approved application whose
 * workspace has no member, it shows a form where the applicant chooses a password and enrols an
 * authenticator, and the account is created on the applicant's address with `admin` in that
 * workspace.
 *
 * **Once, and only in a window.** The database decides both under a row lock (`0020`,
 * `evorra_seat_founder`): the workspace must still have no member, and the decision must be newer
 * than the window. A second submission finds the first one's member and gets nothing. The role
 * this runs as, `evorra_founder`, reaches no table; the two functions are its whole surface.
 *
 * **One transaction, or nothing.** The account, both memberships, the workspace's deny-all policy
 * version 1 and `operator_activated` in the workspace's chain commit together. A refusal decided
 * after a write is thrown, not returned, so the write rolls back with it.
 *
 * Nothing is logged on any path: the password, the code and the key are all in the request.
 */

export const FOUNDER_TOTP_DOMAIN = "evorra-control-plane/founder-totp-v1\n";

/** The register's id shape, `tenant_applications_id_shape`. */
const APPLICATION_ID = /^app_[A-Za-z0-9_-]{22}$/;

const enrolment = totpEnrolment({
  domain: FOUNDER_TOTP_DOMAIN,
  bindingKey: "applicationId",
  bindingPattern: APPLICATION_ID,
});

const passwordSchema = z.string().min(12).max(1_024);
const appendOperatorEvent = createTransactionalAuditAppender("operator");

/**
 * A row `evorra_founder_candidate` returns. drizzle's node-postgres driver hands `timestamptz` back
 * as text on a raw `execute` (it replaces pg's parser), so the instant is read from either shape
 * and refused if it is not one.
 */
const candidateRow = z.object({
  sub: z.string().min(1).max(256),
  workspace_id: slugSchema,
  decided_at: z
    .union([z.date(), z.string().max(64)])
    .transform((value) => (value instanceof Date ? value : new Date(value)))
    .refine((value) => Number.isFinite(value.getTime())),
});

/** A row `evorra_seat_founder` returns. */
const seatedRow = z.object({ seated_sub: z.string(), seated_workspace: z.string() });

export type FounderCandidate = Readonly<{ sub: string; workspaceId: string; decidedAt: Date }>;

/**
 * The open seat of one application, or nothing. Throws when the register does not answer, so the
 * caller can tell "no seat" from "could not ask".
 */
export async function readFounderCandidate(
  db: Database,
  applicationId: string,
): Promise<FounderCandidate | undefined> {
  const result = await db.execute(
    sql`select sub, workspace_id, decided_at from evorra_founder_candidate(${applicationId})`,
  );
  const parsed = candidateRow.safeParse(result.rows[0]);
  if (!parsed.success) return undefined;
  return Object.freeze({
    sub: parsed.data.sub,
    workspaceId: parsed.data.workspace_id,
    decidedAt: parsed.data.decided_at,
  });
}

/** Whether a decision at `decidedAt` is still inside a window of `windowMs` at `now`. */
export function insideWindow(decidedAt: Date, windowMs: number, now: number): boolean {
  return decidedAt.getTime() + windowMs > now;
}

export type FounderSeatView =
  /** No keys, no database or an unreadable window: the seat cannot be offered on this deployment. */
  | { readonly kind: "disabled" }
  /** The workspace already has a member, which is the only reason an approved one has no seat. */
  | { readonly kind: "taken" }
  /** The decision is older than the window. */
  | { readonly kind: "window_closed" }
  | { readonly kind: "unavailable" }
  | {
      readonly kind: "open";
      /**
       * The workspace, for the authenticator's label. Not the address: the status page has never
       * shown whose application it is (0018), and the seat does not change that.
       */
      readonly workspaceId: string;
      readonly secret: string;
      readonly envelope: string;
    };

const DISABLED: FounderSeatView = Object.freeze({ kind: "disabled" });
const TAKEN: FounderSeatView = Object.freeze({ kind: "taken" });
const WINDOW_CLOSED: FounderSeatView = Object.freeze({ kind: "window_closed" });
const SEAT_UNAVAILABLE: FounderSeatView = Object.freeze({ kind: "unavailable" });

export type FounderSeatDeps = Readonly<{
  signer: IdentitySigner | undefined;
  verifier: IdentityVerifier | undefined;
  /** The `evorra_founder` handle, `founderDatabase(url)`; `undefined` when no database is set. */
  db: Database | undefined;
  /** `undefined` when the window setting is present but unreadable. */
  windowMs: number | undefined;
  clock: () => number;
  random?: (bytes: number) => Uint8Array;
}>;

/**
 * What the status page shows under an approved, ready workspace. Never throws. The page calls this
 * only for `approved_ready`, so an empty candidate means the seat was taken.
 */
export async function loadFounderSeat(
  token: unknown,
  deps: FounderSeatDeps,
): Promise<FounderSeatView> {
  if (
    deps.signer === undefined ||
    deps.verifier === undefined ||
    deps.db === undefined ||
    deps.windowMs === undefined
  ) {
    return DISABLED;
  }
  const opened = openApplicationStatusToken({ token, verifier: deps.verifier });
  const now = instantOf(deps.clock);
  if (!opened.ok || now === undefined) {
    return DISABLED;
  }
  let candidate: FounderCandidate | undefined;
  try {
    candidate = await readFounderCandidate(deps.db, opened.applicationId);
  } catch {
    return SEAT_UNAVAILABLE;
  }
  if (candidate === undefined) {
    return TAKEN;
  }
  if (!insideWindow(candidate.decidedAt, deps.windowMs, now)) {
    return WINDOW_CLOSED;
  }
  const minted = mintFounderEnvelope({
    sub: candidate.sub,
    applicationId: opened.applicationId,
    now,
    signer: deps.signer,
    ...(deps.random === undefined ? {} : { random: deps.random }),
  });
  if (!minted.ok) {
    return DISABLED;
  }
  return Object.freeze({
    kind: "open",
    workspaceId: candidate.workspaceId,
    secret: minted.secret,
    envelope: minted.envelope,
  });
}

/** The seed and envelope a submission must carry, bound to this address and this application. */
export function mintFounderEnvelope(input: {
  readonly sub: string;
  readonly applicationId: string;
  readonly now: number;
  readonly signer: IdentitySigner;
  readonly random?: (bytes: number) => Uint8Array;
}): MintedTotpEnrolment {
  return enrolment.mint({
    sub: input.sub,
    binding: input.applicationId,
    now: input.now,
    signer: input.signer,
    ...(input.random === undefined ? {} : { random: input.random }),
  });
}

export type SeatFounderDeps = Readonly<{
  /** The `evorra_founder` handle. */
  db: Database;
  clock: () => number;
  verifier: IdentityVerifier;
  secrets: OperatorSecretsPort;
  windowMs: number;
  /** Injected so a test can use cheap scrypt parameters; production passes nothing. */
  hashPassword?: (password: unknown) => PasswordHashResult;
}>;

export type SeatFounderInput = Readonly<{
  token: unknown;
  password: unknown;
  totpCode: unknown;
  envelope: unknown;
}>;

export type SeatFounderResult =
  | { readonly ok: true; readonly sub: string; readonly workspaceId: string }
  /** The status token is forged, minted for another step, or malformed. */
  | { readonly ok: false; readonly code: "invalid_link" }
  /** No open seat: taken, never approved, or the workspace is not active. One code for all. */
  | { readonly ok: false; readonly code: "not_available" }
  /** The decision is older than the window. */
  | { readonly ok: false; readonly code: "expired" }
  | { readonly ok: false; readonly code: "invalid_enrollment" }
  | { readonly ok: false; readonly code: "totp_mismatch" }
  | { readonly ok: false; readonly code: "weak_password" }
  /** The applicant address already has an account here; v1 does not join it to the workspace. */
  | { readonly ok: false; readonly code: "account_exists" }
  | { readonly ok: false; readonly code: "unavailable" };

export type SeatFounderRefusal = Extract<SeatFounderResult, { ok: false }>["code"];

const UNAVAILABLE = Object.freeze({ ok: false, code: "unavailable" }) satisfies SeatFounderResult;

/** SQLSTATE `evorra_seat_founder` raises for an address that already has an account. */
export const ACCOUNT_EXISTS_STATE = "EV001";

/**
 * A refusal decided after this transaction has written something. Thrown rather than returned,
 * because returning from the callback commits what came before it.
 */
class PostWriteRefusal extends Error {
  public readonly result: SeatFounderResult;

  public constructor(result: SeatFounderResult) {
    super("post_write_refusal");
    this.name = "PostWriteRefusal";
    this.result = result;
  }
}

function refuse(code: SeatFounderRefusal): SeatFounderResult {
  return { ok: false, code };
}

/**
 * Seats the applicant as the first administrator.
 *
 * Before the transaction, in this order, each step never further than the one before allowed:
 * the token opens; the seat is open; the window has not closed; the envelope was minted for this
 * address and this application; the code matches its seed; the password has an acceptable length;
 * scrypt and the seed's wrapping run. The two expensive steps stay outside the transaction because
 * the chain lock serialises every audit write of the deployment.
 *
 * Inside: the workspace's chain lock first (as `evorra_workspace`, which may take it), then the
 * seat function (as `evorra_founder`), then the deny-all version 1 and `operator_activated` (as
 * `evorra_workspace` again, so both land in that workspace).
 */
export async function seatFounder(
  deps: SeatFounderDeps,
  input: SeatFounderInput,
): Promise<SeatFounderResult> {
  const opened = openApplicationStatusToken({ token: input.token, verifier: deps.verifier });
  if (!opened.ok) {
    return refuse("invalid_link");
  }
  const applicationId = opened.applicationId;
  const now = instantOf(deps.clock);
  if (now === undefined) {
    return UNAVAILABLE;
  }
  let candidate: FounderCandidate | undefined;
  try {
    candidate = await readFounderCandidate(deps.db, applicationId);
  } catch {
    return UNAVAILABLE;
  }
  if (candidate === undefined) {
    return refuse("not_available");
  }
  if (!insideWindow(candidate.decidedAt, deps.windowMs, now)) {
    return refuse("expired");
  }
  const seed = enrolment.verify(input.envelope, {
    expectedSub: candidate.sub,
    expectedBinding: applicationId,
    now,
    verifier: deps.verifier,
  });
  if (!seed.ok) {
    return refuse("invalid_enrollment");
  }
  if (!verifyTotp(seed.secret, input.totpCode, now).valid) {
    return refuse("totp_mismatch");
  }
  if (!passwordSchema.safeParse(input.password).success) {
    return refuse("weak_password");
  }
  const hashed = (deps.hashPassword ?? scryptPassword)(input.password);
  if (!hashed.ok) {
    return UNAVAILABLE;
  }
  const wrapped = deps.secrets.wrap(seed.secret, candidate.sub);
  if (!wrapped.ok) {
    return UNAVAILABLE;
  }

  const seat = candidate;
  const decidedAfter = new Date(now - deps.windowMs).toISOString();
  try {
    return await deps.db.transaction(async (tx): Promise<SeatFounderResult> => {
      await tx.execute(sql`select set_config('evorra.workspace_id', ${seat.workspaceId}, true)`);
      await tx.execute(sql`set local role evorra_workspace`);
      await beginChainWrite(tx);
      await tx.execute(sql`set local role evorra_founder`);
      const result = await tx.execute(sql`
        select seated_sub, seated_workspace from evorra_seat_founder(
          ${applicationId},
          ${hashed.encoded},
          ${Buffer.from(wrapped.wrapped)}::bytea,
          ${decidedAfter}::timestamptz
        )
      `);
      if (result.rows.length === 0) {
        // The function wrote nothing: the seat was taken, or the window closed, between the read
        // above and this lock.
        return refuse("not_available");
      }
      const row = seatedRow.safeParse(result.rows[0]);
      if (
        !row.success ||
        row.data.seated_sub !== seat.sub ||
        row.data.seated_workspace !== seat.workspaceId
      ) {
        // The account and memberships were just written; committing them for a seat other than
        // the one this request checked would be a seat nobody approved.
        throw new PostWriteRefusal(UNAVAILABLE);
      }
      await tx.execute(sql`set local role evorra_workspace`);
      await writeInitialPolicy(tx, seat.sub);
      // The founder activating their own account: actor and subject are the same person, because
      // nobody else knows either secret.
      await appendOperatorEvent(
        tx,
        buildOperatorEvent({
          kind: "operator_activated",
          operatorSub: seat.sub,
          outcome: "success",
          subjectSub: seat.sub,
          roles: ["admin"],
          now: () => now,
        }),
      );
      return { ok: true, sub: seat.sub, workspaceId: seat.workspaceId };
    });
  } catch (error) {
    if (error instanceof PostWriteRefusal) {
      return error.result;
    }
    if (sqlStateOf(error) === ACCOUNT_EXISTS_STATE) {
      return refuse("account_exists");
    }
    return UNAVAILABLE;
  }
}
