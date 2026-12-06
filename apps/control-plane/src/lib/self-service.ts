import { operatorAccounts, type Database } from "@mcpshield/db";

import { findOperatorAccount, type OperatorAccount } from "./operator-accounts";
import { sqlStateOf } from "./sql-errors";

/**
 * The one decision hosted mode adds to the register: whether a self-service sign-in (Google, or
 * an email and a password) gets a row, gets the row it already has, or gets nothing.
 *
 * Insert or read, never update. The register's trigger would refuse an UPDATE of anything but
 * `active` anyway, but the point is stronger than that: there is no code path here that could
 * lower `mfa_required`, change roles or overwrite a credential, so an operator's row is never
 * one bug away from being taken over by someone who merely knows the address.
 *
 * Every refusal is the same code. The caller shows one sentence for a taken address, a domain
 * outside the allowlist and an operator's address alike, so the form does not enumerate accounts.
 * The audit chain, written by the caller, keeps the difference.
 */

/** What a self-service account may do: read. Elevation is an admin's act, not a sign-up's. */
export const SELF_SERVICE_ROLES: readonly ["reviewer"] = Object.freeze(["reviewer"] as const);

/** What a Google row carries in the hash column; the CHECK in migration 0006 admits nothing else. */
export const GOOGLE_PASSWORD_MARKER = "oauth:google";

export type SelfServiceInput =
  | { readonly provider: "google"; readonly sub: string }
  | { readonly provider: "password"; readonly sub: string; readonly passwordHash: string };

export type SelfServiceResult =
  | { readonly ok: true; readonly roles: readonly string[]; readonly created: boolean }
  | { readonly ok: false; readonly code: "refused" | "unavailable" };

const REFUSED: SelfServiceResult = Object.freeze({ ok: false, code: "refused" });
const UNAVAILABLE: SelfServiceResult = Object.freeze({ ok: false, code: "unavailable" });

/** Unset allowlist: every address may self-provision. Set: only these domains, exactly. */
export function domainAllowed(sub: string, allowed: readonly string[] | undefined): boolean {
  if (allowed === undefined) {
    return true;
  }
  const domain = sub.slice(sub.lastIndexOf("@") + 1);
  return allowed.includes(domain);
}

/**
 * Google signs in only rows that Google created. A password row — an operator with a second
 * factor, or an email account — keeps its own path: accepting Google for it would skip the
 * factor the row was created with, which is exactly the bypass this module must not contain.
 * An email sign-up for an address that exists, whatever created it, is a taken address.
 */
function existingDecision(existing: OperatorAccount, input: SelfServiceInput): SelfServiceResult {
  if (input.provider === "google" && existing.provider === "google" && existing.active) {
    return { ok: true, roles: existing.roles, created: false };
  }
  return REFUSED;
}

export async function provisionSelfServiceAccount(
  db: Database,
  input: SelfServiceInput,
  allowedDomains?: readonly string[],
): Promise<SelfServiceResult> {
  let existing: OperatorAccount | undefined;
  try {
    existing = await findOperatorAccount(db, input.sub);
  } catch (error) {
    return unavailable("read", error);
  }
  if (existing !== undefined) {
    return existingDecision(existing, input);
  }
  if (!domainAllowed(input.sub, allowedDomains)) {
    return REFUSED;
  }
  try {
    await db.insert(operatorAccounts).values({
      sub: input.sub,
      email: input.sub,
      passwordHash: input.provider === "google" ? GOOGLE_PASSWORD_MARKER : input.passwordHash,
      totpSecret: null,
      provider: input.provider,
      mfaRequired: false,
      roles: [...SELF_SERVICE_ROLES],
      active: true,
    });
  } catch (error) {
    // 23505: the address was created between the read and the insert — two first sign-ins
    // racing, or a sign-up racing an invite. The row that won is not inspected again here; the
    // caller answers as for any taken address and the person tries once more.
    return sqlStateOf(error) === "23505" ? REFUSED : unavailable("insert", error);
  }
  return { ok: true, roles: SELF_SERVICE_ROLES, created: true };
}

/**
 * The person sees "unavailable"; the operator running the deployment gets one line on stderr with
 * the step and the SQLSTATE — five characters of class, never the message, which would carry the
 * SQL and its parameters. Without this, a register whose migrations are behind the build would be
 * indistinguishable from a register that is down.
 */
function unavailable(step: "read" | "insert", error: unknown): SelfServiceResult {
  process.stderr.write(
    `${JSON.stringify({ self_service_unavailable: true, step, sqlstate: sqlStateOf(error) ?? null })}\n`,
  );
  return UNAVAILABLE;
}
