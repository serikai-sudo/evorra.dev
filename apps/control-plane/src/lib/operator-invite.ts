import { operatorAccounts, type Database } from "@mcpshield/db";
import { eq } from "drizzle-orm";
import {
  generateTotpSecret,
  hashPassword,
  totpEnrollmentUri,
  type OperatorSecretsPort,
} from "@mcpshield/identity";
import { randomBytes } from "node:crypto";

import { canonicalSubject } from "./operator-accounts";
import { sqlStateOf } from "./sql-errors";

/**
 * Creating an operator account: the only path in the product that does.
 *
 * Two secrets are produced here and shown to the admin exactly once, in the response of the action
 * that called this. Neither is stored in a readable form: the password becomes a scrypt record and
 * the TOTP seed is sealed to this account. Neither is logged, revalidated into a payload or put on
 * a second screen, because a temporary password that can be read twice is a password with no
 * owner.
 *
 * **Three limits this carries on purpose.**
 *
 * **It creates a reader, and nothing else.** Whoever creates an account here sees its first
 * password, and there is no path in this build for the new operator to change it, so the creator
 * keeps the ability to act as that person. An account that could approve would therefore hand one
 * admin two approving identities, and four eyes would mean one person twice — on the very screen
 * whose subject is that it does not. A `reviewer` can read the register and the reports and
 * change nothing, so the creator gains nothing by holding its credential. Provisioning somebody
 * who may propose or approve stays with whoever administers the database, until there is a way
 * for an operator to set their own password.
 *
 * **It cannot grant `admin`.** Creating an account leaves no entry in the audit chain — there is
 * no event type for it and this step adds no migration — so the one untraceable write in the
 * system must not be able to produce full rights either.
 *
 * **It writes nothing to the chain.** Saying so is the point: the screen that offers this says it
 * too, rather than letting an operator assume the trail covers everything.
 */

/**
 * The roles the console may grant: one, and it is read-only. `operator` and `admin` are both
 * deliberately absent, for the two different reasons above.
 */
export const INVITABLE_ROLES = ["reviewer"] as const;

export type InvitableRole = (typeof INVITABLE_ROLES)[number];

export type InviteInput = {
  readonly email: string;
  readonly roles: readonly string[];
  /** The admin pressing the button, as the register must still know them. */
  readonly actorSub: string;
};

export type InviteDeps = {
  readonly secrets: OperatorSecretsPort;
  /** Injected so a test can pin both secrets; production uses the real generators. */
  readonly generate?: {
    readonly password: () => string;
    readonly secret: () => string;
  };
};

export type InviteResult =
  | {
      readonly ok: true;
      readonly sub: string;
      readonly roles: readonly InvitableRole[];
      /** Shown once, never stored in this form. */
      readonly temporaryPassword: string;
      /** The base32 seed, for an authenticator that is typed into rather than scanned. */
      readonly secretBase32: string;
      readonly uri: string;
    }
  /** The address or the roles could not make a legal account; nothing was written. */
  | { readonly ok: false; readonly code: "invalid_input" }
  /** A role the console does not grant was asked for; see the three limits above. */
  | { readonly ok: false; readonly code: "role_not_grantable" }
  /** The admin's own account is deactivated, whatever their session still says. */
  | { readonly ok: false; readonly code: "actor_inactive" }
  /** The register did not answer, so whether the account exists is not known. */
  | { readonly ok: false; readonly code: "unconfirmed" }
  /** An account with this address exists. One address is one identity. */
  | { readonly ok: false; readonly code: "taken" }
  /** A secret could not be produced or sealed, so no account was created without one. */
  | { readonly ok: false; readonly code: "secret_failed" }
  | { readonly ok: false; readonly code: "rejected" }
  | { readonly ok: false; readonly code: "unavailable" };

/** The issuer an authenticator shows beside the code. */
const ISSUER = "evorra";
/**
 * 16 characters from a 50-letter alphabet: about 90 bits, well over the 12-character floor
 * `hashPassword` enforces, and short enough to be read off a screen and typed once.
 */
const PASSWORD_CHARS = 16;
const PASSWORD_ALPHABET = "abcdefghijkmnpqrstuvwxyz23456789ACEFHJKLMNPRTUVWXY";

/**
 * A temporary password with no ambiguous glyphs, so reading it off a screen and typing it into
 * another machine is not where an enrolment fails. Rejection sampling, because the modulo of a
 * byte over an alphabet that does not divide 256 would make some characters likelier than others.
 */
function temporaryPassword(): string {
  const limit = Math.floor(256 / PASSWORD_ALPHABET.length) * PASSWORD_ALPHABET.length;
  let out = "";
  while (out.length < PASSWORD_CHARS) {
    for (const byte of randomBytes(PASSWORD_CHARS)) {
      if (byte < limit && out.length < PASSWORD_CHARS) {
        out += PASSWORD_ALPHABET[byte % PASSWORD_ALPHABET.length] ?? "";
      }
    }
  }
  return out;
}

/** The asked-for roles, as the console may grant them, or nothing. */
function grantableRoles(
  roles: readonly string[],
): { readonly ok: true; readonly roles: readonly InvitableRole[] } | { readonly ok: false } {
  const unique = [...new Set(roles)];
  if (unique.length < 1 || unique.length > INVITABLE_ROLES.length) {
    return { ok: false };
  }
  const granted = unique.filter((role): role is InvitableRole =>
    (INVITABLE_ROLES as readonly string[]).includes(role),
  );
  return granted.length === unique.length ? { ok: true, roles: granted } : { ok: false };
}

export async function inviteOperator(
  db: Database,
  input: InviteInput,
  deps: InviteDeps,
): Promise<InviteResult> {
  const sub = canonicalSubject(input.email);
  if (sub === undefined) {
    return { ok: false, code: "invalid_input" };
  }
  // Asking for a role that exists and is not grantable is a different answer from asking for one
  // that does not exist: an admin who tried to create an operator should be told which rule that
  // is, not that they typed something wrong.
  if (input.roles.some((role) => role === "admin" || role === "operator")) {
    return { ok: false, code: "role_not_grantable" };
  }
  const roles = grantableRoles(input.roles);
  if (!roles.ok) {
    return { ok: false, code: "invalid_input" };
  }

  // The admin as the register knows them, now. Their session says `admin` for fifteen minutes
  // without consulting the register, so an admin deactivated a minute ago still holds a token
  // that would otherwise create accounts.
  const actor = canonicalSubject(input.actorSub);
  if (actor === undefined) {
    return { ok: false, code: "invalid_input" };
  }
  try {
    const rows = await db
      .select({ active: operatorAccounts.active })
      .from(operatorAccounts)
      .where(eq(operatorAccounts.sub, actor))
      .limit(1);
    if (rows[0]?.active !== true) {
      return { ok: false, code: "actor_inactive" };
    }
  } catch {
    return { ok: false, code: "unavailable" };
  }

  const password = (deps.generate?.password ?? temporaryPassword)();
  const hashed = hashPassword(password);
  if (!hashed.ok) {
    return { ok: false, code: "secret_failed" };
  }
  const secretBase32 = (deps.generate?.secret ?? generateTotpSecret)();
  // Sealed to this address: the blob of one account must not decrypt under another, or whoever can
  // write a row could give a new account a second factor they already hold.
  const wrapped = deps.secrets.wrap(secretBase32, sub);
  if (!wrapped.ok) {
    return { ok: false, code: "secret_failed" };
  }

  try {
    await db.insert(operatorAccounts).values({
      sub,
      email: sub,
      passwordHash: hashed.encoded,
      totpSecret: wrapped.wrapped,
      roles: [...roles.roles],
      active: true,
    });
  } catch (error) {
    return { ok: false, code: failureCode(error) };
  }
  return {
    ok: true,
    sub,
    roles: roles.roles,
    temporaryPassword: password,
    secretBase32,
    uri: totpEnrollmentUri({ issuer: ISSUER, account: sub, secretBase32 }),
  };
}

/**
 * A duplicate address is told apart from everything else, and nothing else is told apart at all:
 * a `DrizzleQueryError` carries the SQL and its parameters, which here would mean the password
 * record and the sealed seed.
 */
function failureCode(error: unknown): "taken" | "rejected" | "unconfirmed" {
  const state = sqlStateOf(error);
  if (state === undefined) {
    // No SQLSTATE means the insert did not come back with an answer — a connection lost at COMMIT
    // is the case. The account may exist and may not, and the one thing not to say is that
    // nothing was created: the secrets for it are gone either way, so an admin has to look.
    return "unconfirmed";
  }
  if (state === "23505") {
    return "taken";
  }
  // 23xxx aborts the statement, so there is certainly no row. Anything else — a timeout, a lost
  // connection mid-statement — leaves the same doubt as no SQLSTATE at all.
  return state.startsWith("23") ? "rejected" : "unconfirmed";
}
