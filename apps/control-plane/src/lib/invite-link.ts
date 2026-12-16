import { buildOperatorEvent, createTransactionalAuditAppender } from "@mcpshield/audit";
import {
  operatorAccounts,
  operatorMemberships,
  operatorInvites,
  slugSchema,
  type Database,
} from "@mcpshield/db";
import {
  hashPassword as scryptPassword,
  verifyTotp,
  type IdentityVerifier,
  type OperatorSecretsPort,
  type PasswordHashResult,
} from "@mcpshield/identity";
import { and, eq, sql } from "drizzle-orm";
import { createHash, randomBytes } from "node:crypto";
import { z } from "zod";

import { beginChainWrite, instantOf } from "./chain-write";
import { verifyClaimTotpEnvelope } from "./claim-totp";
import { canonicalSubject } from "./operator-accounts";
import { sqlStateOf } from "./sql-errors";

/**
 * Creating an operator without anybody learning that operator's credentials.
 *
 * The path this replaced had an admin type the first password and read the TOTP seed off a screen.
 * Its own notes said what that costs: the creator can act as the person they created, so the
 * console granted nothing above `reviewer`, and four-eyes held by convention rather than by
 * construction. Here an admin mints a one-time link and learns nothing else. The
 * invitee chooses their own password, enrols their own authenticator, and the account comes into
 * existence at that moment — so two operators approving a policy version really are two people.
 *
 * **The link is a secret this module returns exactly once.** Only its SHA-256 is stored. It is
 * never logged, never put in a query string by anything here, and cannot be read back out of the
 * register: `createInvite` returns it to its caller and that is the only copy.
 *
 * **Both halves are atomic.** The row and its audit record are written in one transaction, so an
 * account exists if and only if the chain says who invited it and who activated it. The repo's
 * other writers append after committing and report `unlogged` when the chain refuses, which is
 * right for a policy version — an approved version with no entry is a gap an operator can see.
 * It is wrong here: an account that can sign in with no record of being created is not a visible
 * gap, it is an untraceable operator. Hence `createTransactionalAuditAppender`, and hence the
 * chain lock as each transaction's first statement.
 *
 * **`admin` is not invitable**, in this module and in the database (migration 0008). An invitation
 * is claimed by somebody nobody is watching, so it must not be able to produce full rights.
 */

/** Statement timeout of a revocation, ms. One UPDATE on a primary key; it must not wait. */
const REVOKE_TIMEOUT_MS = 5_000;

/** How long an unclaimed invitation stays claimable. Seven days; see `MCPSHIELD_INVITE_TTL_MS`. */
export const INVITE_TTL_MS = 604_800_000;

/** 32 random bytes in base64url: exactly 43 characters, no padding. */
const TOKEN_PATTERN = /^[A-Za-z0-9_-]{43}$/;
const TOKEN_BYTES = 32;
/** `inv_` and 16 random bytes in base64url, as the `operator_invites_id_shape` CHECK demands. */
const ID_PATTERN = /^inv_[A-Za-z0-9_-]{22}$/;
const ID_BYTES = 16;

/** What `hashPassword` enforces as a floor, stated here so a weak password is refused by name. */
const passwordSchema = z.string().min(12).max(1_024);

/** The roles an invitation may grant. `admin` is absent on purpose; see above. */
export const INVITABLE_ROLES = ["reviewer", "operator"] as const;

export type InvitableRole = (typeof INVITABLE_ROLES)[number];

const roleSchema = z.enum(INVITABLE_ROLES);

/** One appender for this module: stateless, and it may only write the operator half. */
const appendOperatorEvent = createTransactionalAuditAppender("operator");

export type InviteToken = {
  /** The secret. Returned once, to one caller, and stored nowhere. */
  readonly token: string;
  /** What the register stores instead. */
  readonly tokenHash: Buffer;
};

/**
 * SHA-256 of the token as it travels, so one definition serves minting and lookup and the two
 * cannot disagree. A token that is not the exact shape this module issues is not hashed at all:
 * the caller gets nothing to look up, which becomes the same refusal as a token that expired.
 */
export function hashInviteToken(token: unknown): Buffer | undefined {
  if (typeof token !== "string" || !TOKEN_PATTERN.test(token)) {
    return undefined;
  }
  return createHash("sha256").update(token, "ascii").digest();
}

/** A fresh link. `undefined` if the random source did not answer with what it was asked for. */
export function newInviteToken(
  random: (bytes: number) => Uint8Array = randomBytes,
): InviteToken | undefined {
  const bytes = random(TOKEN_BYTES);
  if (bytes.length !== TOKEN_BYTES) {
    return undefined;
  }
  const token = Buffer.from(bytes).toString("base64url");
  const tokenHash = hashInviteToken(token);
  return tokenHash === undefined ? undefined : Object.freeze({ token, tokenHash });
}

/**
 * A register id: `prefix` and 16 random bytes in base64url, 22 characters with no padding — the
 * shape the `*_id_shape` CHECKs of `operator_invites` (`inv_`) and `tenant_applications` (`app_`)
 * demand. `undefined` if the random source did not answer with sixteen bytes. One definition, so
 * two registers cannot drift in how they mint ids.
 */
export function prefixedId(
  prefix: "inv_" | "app_",
  random: (bytes: number) => Uint8Array = randomBytes,
): string | undefined {
  const bytes = random(ID_BYTES);
  if (bytes.length !== ID_BYTES) {
    return undefined;
  }
  const id = `${prefix}${Buffer.from(bytes).toString("base64url")}`;
  return /^(?:inv|app)_[A-Za-z0-9_-]{22}$/.test(id) ? id : undefined;
}

function newInviteId(random: (bytes: number) => Uint8Array): string | undefined {
  const id = prefixedId("inv_", random);
  return id !== undefined && ID_PATTERN.test(id) ? id : undefined;
}

/**
 * The operator running the deployment gets one line on stderr with the step and the SQLSTATE —
 * five characters of class, never the message, which carries the SQL and its parameters, which
 * here would mean the token hash and the password record.
 */
function diagnose(step: string, error: unknown): void {
  process.stderr.write(
    `${JSON.stringify({ invite_unavailable: true, step, sqlstate: sqlStateOf(error) ?? null })}\n`,
  );
}

export type CreateInviteDeps = {
  readonly db: Database;
  /** Epoch milliseconds. Injected so an invitation is reproducible in a test. */
  readonly clock: () => number;
  readonly random: (bytes: number) => Uint8Array;
  /** This deployment's invitation lifetime; the caller reads it from the environment. */
  readonly ttlMs?: number;
};

export type CreateInviteInput = {
  /** The admin pressing the button, as their verified session names them. */
  readonly actorSub: string;
  /** Their roles, from the same verified session. */
  readonly actorRoles: readonly string[];
  readonly email: unknown;
  readonly role: unknown;
};

export type CreateInviteResult =
  | {
      readonly ok: true;
      /** Shown once and stored nowhere. */
      readonly token: string;
      readonly sub: string;
      readonly expiresAt: Date;
    }
  /**
   * Not an admin — including an admin whose account the register has since deactivated. A session
   * carries its roles for fifteen minutes without consulting the register, so the second case is
   * only visible here, and it is the same answer: they may not invite.
   */
  | { readonly ok: false; readonly code: "forbidden" }
  /** The address could not make a legal row; nothing was written. */
  | { readonly ok: false; readonly code: "invalid_email" }
  /** A role an invitation may not grant was asked for, `admin` among them. */
  | { readonly ok: false; readonly code: "invalid_role" }
  /** An account with this address exists. One address is one identity. */
  | { readonly ok: false; readonly code: "already_member" }
  /** A claimable invitation for this address is outstanding. Use it, or wait for it to lapse. */
  | { readonly ok: false; readonly code: "pending_exists" }
  /** The register did not answer, or answered in a way this call cannot act on. */
  | { readonly ok: false; readonly code: "unavailable" };

const UNAVAILABLE = Object.freeze({ ok: false, code: "unavailable" } as const);

export async function createInvite(
  deps: CreateInviteDeps,
  input: CreateInviteInput,
): Promise<CreateInviteResult> {
  // Role first. Nothing below it learns whether the register is reachable, whether the address is
  // taken, or whether an invitation for it is outstanding.
  if (!input.actorRoles.includes("admin")) {
    return { ok: false, code: "forbidden" };
  }
  const role = roleSchema.safeParse(input.role);
  if (!role.success) {
    return { ok: false, code: "invalid_role" };
  }
  const sub = canonicalSubject(input.email);
  const actor = canonicalSubject(input.actorSub);
  if (sub === undefined) {
    return { ok: false, code: "invalid_email" };
  }
  if (actor === undefined) {
    return { ok: false, code: "forbidden" };
  }
  const ttlMs = deps.ttlMs ?? INVITE_TTL_MS;
  const now = instantOf(deps.clock);
  const id = newInviteId(deps.random);
  const minted = newInviteToken(deps.random);
  if (now === undefined || id === undefined || minted === undefined) {
    return UNAVAILABLE;
  }
  // Both instants from one clock, and integer milliseconds either way, which is what the
  // millisecond CHECKs on this table require. `created_at` has a database default, but a lifetime
  // measured from the database's clock to this one's is an interval spanning two clocks: with a
  // short lifetime and a little skew the row would be born expired, or be refused outright by the
  // `expires_at > created_at` CHECK. The evidence of when an invitation was issued is the audit
  // record, which does take the database's clock under the chain lock.
  const createdAt = new Date(now);
  const expiresAt = new Date(now + ttlMs);
  const roles: readonly InvitableRole[] = [role.data];

  try {
    return await deps.db.transaction(
      async (tx): Promise<CreateInviteResult> => {
        await beginChainWrite(tx);
        // The admin as the register knows them, now, under the same lock.
        const actors = await tx
          .select({ active: operatorMemberships.active, roles: operatorMemberships.roles })
          .from(operatorMemberships)
          .where(eq(operatorMemberships.sub, actor))
          .limit(1);
        const admin = actors[0];
        if (!admin?.active || !Array.isArray(admin.roles) || !admin.roles.includes("admin")) {
          return { ok: false, code: "forbidden" };
        }
        const existing = await tx
          .select({ sub: operatorMemberships.sub })
          .from(operatorMemberships)
          .where(eq(operatorMemberships.sub, sub))
          .limit(1);
        if (existing.length > 0) {
          return { ok: false, code: "already_member" };
        }
        // One claimable invitation per address, which the partial unique index also holds. A row
        // that has lapsed is not claimable and must not block the address for good — there is no
        // revocation screen yet — so it is marked `revoked` here and the new one takes its place.
        // `revoked` is what this register calls an invitation that will never be claimed.
        const pending = await tx
          .select({ id: operatorInvites.id, expiresAt: operatorInvites.expiresAt })
          .from(operatorInvites)
          .where(and(eq(operatorInvites.sub, sub), eq(operatorInvites.state, "pending")))
          .limit(1);
        const lapsed = pending[0];
        if (lapsed !== undefined) {
          if (lapsed.expiresAt.getTime() > now) {
            return { ok: false, code: "pending_exists" };
          }
          await tx
            .update(operatorInvites)
            .set({ state: "revoked" })
            .where(eq(operatorInvites.id, lapsed.id));
        }
        await tx.insert(operatorInvites).values({
          id,
          sub,
          roles: [...roles],
          tokenHash: minted.tokenHash,
          invitedBy: actor,
          state: "pending",
          createdAt,
          expiresAt,
        });
        await appendOperatorEvent(
          tx,
          buildOperatorEvent({
            kind: "operator_invited",
            operatorSub: actor,
            outcome: "success",
            subjectSub: sub,
            roles,
            now: () => now,
          }),
        );
        return { ok: true, token: minted.token, sub, expiresAt };
      },
      { isolationLevel: "serializable" },
    );
  } catch (error) {
    // A duplicate here is the partial index: another admin invited the same address while this
    // transaction was in flight. A token-hash collision would say the same thing and is not
    // reachable. Every other integrity violation is a deployment fault the admin cannot act on
    // differently, so it reads as the register not having accepted the invitation.
    if (sqlStateOf(error) === "23505") {
      // Normal operation, not a fault: nothing to put on stderr.
      return { ok: false, code: "pending_exists" };
    }
    diagnose("create", error);
    return UNAVAILABLE;
  }
}

export type PendingInvite = {
  readonly sub: string;
  readonly roles: readonly InvitableRole[];
  readonly tokenHash: string;
};

/**
 * The invitation a link refers to, if it is still claimable.
 *
 * The claim page needs this before it can mint anything: the enrolment envelope is bound to the
 * invited address and to the token's hash, and the page knows neither until it has looked the
 * token up. Read-only, and it returns no secret — the hash it returns is of the token the caller
 * already holds.
 */
export async function readPendingInvite(
  deps: { readonly db: Database; readonly clock: () => number },
  token: unknown,
): Promise<PendingInvite | undefined> {
  const tokenHash = hashInviteToken(token);
  const now = instantOf(deps.clock);
  if (tokenHash === undefined || now === undefined) {
    return undefined;
  }
  try {
    const rows = await deps.db
      .select({
        sub: operatorInvites.sub,
        roles: operatorInvites.roles,
        expiresAt: operatorInvites.expiresAt,
      })
      .from(operatorInvites)
      .where(and(eq(operatorInvites.tokenHash, tokenHash), eq(operatorInvites.state, "pending")))
      .limit(1);
    const row = rows[0];
    if (row === undefined || row.expiresAt.getTime() <= now) {
      return undefined;
    }
    const roles = rolesOf(row.roles);
    return roles === undefined
      ? undefined
      : Object.freeze({ sub: row.sub, roles, tokenHash: tokenHash.toString("hex") });
  } catch (error) {
    diagnose("read", error);
    return undefined;
  }
}

/** `roles` comes back from jsonb as `unknown`; the CHECK bounds it, this names it. */
function rolesOf(value: unknown): readonly InvitableRole[] | undefined {
  const parsed = z.array(roleSchema).min(1).max(2).safeParse(value);
  return parsed.success ? Object.freeze([...new Set(parsed.data)]) : undefined;
}

export type ClaimInviteDeps = {
  readonly db: Database;
  readonly clock: () => number;
  /** Checks the enrolment envelope this console issued; the operator session key's other half. */
  readonly verifier: IdentityVerifier;
  readonly secrets: OperatorSecretsPort;
  /** Injected so a test can use cheap scrypt parameters; production passes nothing. */
  readonly authenticatedSub?: string;
  readonly hashPassword?: (password: unknown) => PasswordHashResult;
};

export type ClaimInviteInput = {
  readonly token: unknown;
  readonly password: unknown;
  readonly totpCode: unknown;
  /** The envelope minted for this invitation when the claim page was rendered. */
  readonly envelope: unknown;
};

export type ClaimInviteResult =
  | { readonly ok: true; readonly sub: string; readonly roles: readonly InvitableRole[] }
  /**
   * There is no claimable invitation for this link. One code for absent, expired and already
   * used: a claimant who guesses a token must not learn which of the three they hit.
   */
  | { readonly ok: false; readonly code: "invalid_or_expired" }
  /** The enrolment envelope is not ours, has lapsed, or belongs to another invitation. */
  | { readonly ok: false; readonly code: "invalid_enrollment" }
  /** The code does not match the seed being enrolled. */
  | { readonly ok: false; readonly code: "totp_mismatch" }
  /** The chosen password is shorter or longer than this console accepts. */
  | { readonly ok: false; readonly code: "weak_password" }
  /** An account with this address appeared first. */
  | { readonly ok: false; readonly code: "already_member" }
  /** The invitation was claimed while this one was in flight. A link works once. */
  | { readonly ok: false; readonly code: "already_claimed" }
  | { readonly ok: false; readonly code: "unavailable" };

/**
 * A refusal decided *after* this transaction has already written something.
 *
 * Thrown rather than returned, because returning from the callback commits what came before it.
 * The one case below is an account that was inserted and a link that then turned out not to be
 * spendable — committing that would be exactly the one-time link used twice that the row lock
 * exists to prevent. Any later refusal added after a write gets the rollback for free.
 */
class PostWriteRefusal extends Error {
  public readonly result: ClaimInviteResult;

  public constructor(result: ClaimInviteResult) {
    super("post_write_refusal");
    this.name = "PostWriteRefusal";
    this.result = result;
  }
}

function prepareEnrollment(
  deps: ClaimInviteDeps,
  input: ClaimInviteInput,
  sub: string,
  tokenHash: string,
  now: number,
):
  | Extract<ClaimInviteResult, { ok: false }>
  | { ok: true; passwordHash: string; totpSecret: Uint8Array } {
  const enrolment = verifyClaimTotpEnvelope(input.envelope, {
    expectedSub: sub,
    expectedTokenHash: tokenHash,
    now,
    verifier: deps.verifier,
  });
  if (!enrolment.ok) {
    return { ok: false, code: "invalid_enrollment" };
  }
  if (!verifyTotp(enrolment.secret, input.totpCode, now).valid) {
    return { ok: false, code: "totp_mismatch" };
  }
  if (!passwordSchema.safeParse(input.password).success) {
    return { ok: false, code: "weak_password" };
  }
  const hashed = (deps.hashPassword ?? scryptPassword)(input.password);
  if (!hashed.ok) {
    return UNAVAILABLE;
  }
  const wrapped = deps.secrets.wrap(enrolment.secret, sub);
  if (!wrapped.ok) {
    return UNAVAILABLE;
  }
  return { ok: true, passwordHash: hashed.encoded, totpSecret: wrapped.wrapped };
}

export async function claimInvite(
  deps: ClaimInviteDeps,
  input: ClaimInviteInput,
): Promise<ClaimInviteResult> {
  const tokenHash = hashInviteToken(input.token);
  const now = instantOf(deps.clock);
  if (tokenHash === undefined) {
    return { ok: false, code: "invalid_or_expired" };
  }
  if (now === undefined) {
    return UNAVAILABLE;
  }
  let found: { readonly id: string; readonly sub: string; readonly roles: unknown } | undefined;
  try {
    const rows = await deps.db
      .select({
        id: operatorInvites.id,
        sub: operatorInvites.sub,
        roles: operatorInvites.roles,
        expiresAt: operatorInvites.expiresAt,
      })
      .from(operatorInvites)
      .where(and(eq(operatorInvites.tokenHash, tokenHash), eq(operatorInvites.state, "pending")))
      .limit(1);
    const row = rows[0];
    found = row !== undefined && row.expiresAt.getTime() > now ? row : undefined;
  } catch (error) {
    diagnose("claim_read", error);
    return UNAVAILABLE;
  }
  if (found === undefined) {
    return { ok: false, code: "invalid_or_expired" };
  }
  const roles = rolesOf(found.roles);
  if (roles === undefined) {
    return UNAVAILABLE;
  }
  const existingIdentity = deps.authenticatedSub === found.sub;
  const enrollment = existingIdentity
    ? undefined
    : prepareEnrollment(deps, input, found.sub, tokenHash.toString("hex"), now);
  if (enrollment && !enrollment.ok) return enrollment;
  const invite = found;

  try {
    return await deps.db.transaction(
      async (tx): Promise<ClaimInviteResult> => {
        await beginChainWrite(tx);
        // The invitation under a row lock: two submissions of one link queue here, and the second
        // sees the first's claim rather than creating a second account.
        const locked = await tx
          .select({ state: operatorInvites.state, expiresAt: operatorInvites.expiresAt })
          .from(operatorInvites)
          .where(eq(operatorInvites.id, invite.id))
          .limit(1)
          .for("update");
        const current = locked[0];
        if (current === undefined || current.state !== "pending") {
          return { ok: false, code: "already_claimed" };
        }
        if (current.expiresAt.getTime() <= now) {
          return { ok: false, code: "invalid_or_expired" };
        }
        if (enrollment) {
          await tx.insert(operatorAccounts).values({
            sub: invite.sub,
            email: invite.sub,
            passwordHash: enrollment.passwordHash,
            totpSecret: enrollment.totpSecret,
            provider: "password",
            mfaRequired: true,
            roles: ["reviewer"],
            active: true,
          });
        }
        await tx
          .insert(operatorMemberships)
          .values({ sub: invite.sub, roles: [...roles], active: true });
        const spent = await tx
          .update(operatorInvites)
          .set({ state: "claimed", claimedAt: new Date(now) })
          .where(and(eq(operatorInvites.id, invite.id), eq(operatorInvites.state, "pending")))
          .returning({ id: operatorInvites.id });
        if (spent.length !== 1) {
          // Unreachable while the row lock above holds, and worth refusing rather than trusting.
          // Thrown, not returned: the account was inserted a moment ago, and committing it beside
          // a link that is still spendable is the one-time link used twice.
          throw new PostWriteRefusal({ ok: false, code: "already_claimed" });
        }
        // The invitee activating their own account: actor and subject are the same person, which
        // is the whole point — nobody else knows either secret.
        await appendOperatorEvent(
          tx,
          buildOperatorEvent({
            kind: "operator_activated",
            operatorSub: invite.sub,
            outcome: "success",
            subjectSub: invite.sub,
            roles,
            now: () => now,
          }),
        );
        return { ok: true, sub: invite.sub, roles };
      },
      { isolationLevel: "serializable" },
    );
  } catch (error) {
    if (error instanceof PostWriteRefusal) {
      // Our own decision, not a failure: rolled back on purpose, and nothing to diagnose.
      return error.result;
    }
    if (sqlStateOf(error) === "23505") {
      return { ok: false, code: "already_member" };
    }
    diagnose("claim", error);
    return UNAVAILABLE;
  }
}

export type RevokeInviteResult =
  | { readonly ok: true; readonly sub: string }
  | { readonly ok: false; readonly code: "forbidden" }
  /** No invitation of that id, including an id this console could not have minted. */
  | { readonly ok: false; readonly code: "not_found" }
  /** Somebody used it. There is an account now, and the members table is where it shows. */
  | { readonly ok: false; readonly code: "already_claimed" }
  | { readonly ok: false; readonly code: "already_revoked" }
  | { readonly ok: false; readonly code: "unavailable" };

/**
 * Withdraws an invitation nobody has used.
 *
 * It lives here rather than beside the team screen's other write because this table has one owner:
 * minting, claiming and withdrawing are one lifecycle, and the rule about what an id is, what
 * `state` may become and which columns an UPDATE may touch should have one place to be wrong in.
 *
 * **It appends nothing to the chain, and it must not take the chain lock.** There is no
 * `operator_revoked` event type — migration `0007` added four account types and this is not one of
 * them — so there is nothing for the lock to serialise against, and taking it would queue a
 * revocation behind every audit write in the deployment for no gain. The envelope below exists for
 * the statement timeout, which is the only way this repository bounds a query.
 *
 * The register's guard permits a change to `state` and `claimed_at` and nothing else, and
 * `operator_invites_claimed_at_matches_state` requires `claimed_at` to stay NULL for any state but
 * `claimed`, so this sets `state` alone. A DELETE is not an alternative at all: the `0008` rule
 * swallows it silently, so it would report success having changed nothing.
 *
 * `expires_at` is deliberately not in the predicate. A lapsed invitation is still `pending` and
 * still holds its address through `operator_invites_pending_sub_key`, so withdrawing one is
 * precisely the useful act — the same thing `createInvite` does for itself when it supersedes one.
 */
export async function revokeInvite(
  deps: { readonly db: Database },
  input: {
    readonly actorSub: string;
    readonly actorRoles: readonly string[];
    readonly inviteId: unknown;
  },
): Promise<RevokeInviteResult> {
  // Role first, as everywhere on this path: nothing below it learns whether the register is
  // reachable or whether an invitation of that id exists.
  if (!input.actorRoles.includes("admin")) {
    return { ok: false, code: "forbidden" };
  }
  const id = input.inviteId;
  if (typeof id !== "string" || !ID_PATTERN.test(id)) {
    // Not an id this console could have minted, so the register is never asked. The same answer as
    // an id it does not hold: to an admin both mean "there is no such invitation", and a second
    // code would only tell them apart a stale page from an edited one.
    return { ok: false, code: "not_found" };
  }
  try {
    return await deps.db.transaction(
      async (tx): Promise<RevokeInviteResult> => {
        // A constant, not input: SET takes no bind parameters.
        await tx.execute(sql.raw(`SET LOCAL statement_timeout = ${String(REVOKE_TIMEOUT_MS)}`));
        const [admin] = await tx
          .select({ roles: operatorMemberships.roles })
          .from(operatorMemberships)
          .where(
            and(eq(operatorMemberships.sub, input.actorSub), eq(operatorMemberships.active, true)),
          )
          .limit(1)
          .for("share");
        if (!Array.isArray(admin?.roles) || !admin.roles.includes("admin")) {
          return { ok: false, code: "forbidden" };
        }
        const revoked = await tx
          .update(operatorInvites)
          .set({ state: "revoked" })
          .where(and(eq(operatorInvites.id, id), eq(operatorInvites.state, "pending")))
          .returning({ sub: operatorInvites.sub });
        const row = revoked[0];
        if (row !== undefined) {
          return { ok: true, sub: row.sub };
        }
        // Only now, and only to say which. The rowcount above is the truth; this read is the
        // reason. Reading first and updating after would race the other way: a claim landing in
        // between would have this report a precise-sounding success for an update that did nothing.
        const current = await tx
          .select({ state: operatorInvites.state })
          .from(operatorInvites)
          .where(eq(operatorInvites.id, id))
          .limit(1);
        switch (current[0]?.state) {
          case "claimed":
            return { ok: false, code: "already_claimed" };
          case "revoked":
            return { ok: false, code: "already_revoked" };
          case undefined:
            return { ok: false, code: "not_found" };
          default:
            // `pending` after an update that matched nothing is not a state this register has.
            return UNAVAILABLE;
        }
      },
      // Read committed, the default: one statement decides the outcome and nothing here depends on
      // a snapshot. Serializable would add a serialization failure for no gain.
      { isolationLevel: "read committed" },
    );
  } catch (error) {
    diagnose("revoke", error);
    return UNAVAILABLE;
  }
}

export async function workspaceForInvite(
  db: Database,
  token: unknown,
): Promise<string | undefined> {
  const hash = hashInviteToken(token);
  if (!hash) return undefined;
  const result = await db.execute(sql`select evorra_invite_workspace(${hash}) as workspace_id`);
  const parsed = slugSchema.safeParse(result.rows[0]?.["workspace_id"]);
  return parsed.success ? parsed.data : undefined;
}
