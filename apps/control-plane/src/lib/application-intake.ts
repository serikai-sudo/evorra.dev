import type { Database } from "@mcpshield/db";
import { isSafeText } from "@mcpshield/security-ir";
import { sql } from "drizzle-orm";

import { FIELD_ERROR_TEXT } from "./apply-view";
import { instantOf } from "./chain-write";
import { prefixedId } from "./invite-link";
import { canonicalSubject } from "./operator-accounts";
import { constraintOf, sqlStateOf } from "./sql-errors";

/**
 * The public intake: a company nobody here has met asks for a workspace.
 *
 * This is the first writer anybody outside the deployment can reach, so it holds the least:
 * - it writes through `evorra_intake` (0016), which may INSERT the ten columns of an undecided
 *   application and nothing else — it cannot read the register, cannot decide, cannot rewrite;
 * - it inserts in `collecting`, the state the orchestrator picks up, and never a decided one —
 *   the role has no grant on the decision columns, so it could not if it tried;
 * - it names exactly those ten columns in raw SQL. drizzle's `insert().values()` lists every
 *   column of the table and sends DEFAULT for the ones not given, and Postgres checks the column
 *   privilege of every column an INSERT names, DEFAULT included, so the builder would ask for the
 *   very grants 0016 withholds;
 * - it uses no RETURNING (that would need SELECT): the id is minted before the insert.
 *
 * One live application per address is the register's own rule: `tenant_applications_active_applicant_key`
 * is a partial unique index over `submitted` and `collecting`, and its 23505 is this writer's
 * `already_applied`. Every other failure is `unavailable`, with one stderr line carrying the
 * SQLSTATE and nothing the applicant typed.
 */

export type IntakeField =
  | "applicantSub"
  | "orgLegalName"
  | "orgCountry"
  | "orgIdentifierType"
  | "orgIdentifierValue"
  | "requestedWorkspaceSlug";

export type IntakeFieldError =
  | "email"
  | "legal_name"
  | "country"
  | "identifier_type"
  | "bin_digits"
  | "identifier_text"
  | "slug";

export type IntakeRefusal = "invalid_input" | "already_applied" | "unavailable";

export type FieldErrors = Readonly<Partial<Record<IntakeField, IntakeFieldError>>>;

export type IntakeResult =
  | { readonly ok: true; readonly applicationId: string }
  | {
      readonly ok: false;
      readonly code: "invalid_input";
      /** The machine reason per field, for the screen's own sentence and its echo. */
      readonly errors: FieldErrors;
      /** The same, as the sentence: field name → a short reason that repeats nothing typed. */
      readonly fieldErrors: Readonly<Record<string, string>>;
    }
  | { readonly ok: false; readonly code: "already_applied" | "unavailable" };

export type IntakeDeps = {
  readonly db: Database;
  readonly clock: () => number;
  readonly ttlMs: number;
  /** Sixteen random bytes per call. Injected so a test can mint a known id. */
  readonly random?: (bytes: number) => Uint8Array;
};

/** A parsed application, in exactly the spelling the register stores. */
export type IntakeApplication = Readonly<{
  applicantSub: string;
  orgLegalName: string;
  orgCountry: string;
  orgIdentifierType: "kz_bin" | "generic";
  orgIdentifierValue: string;
  requestedWorkspaceSlug: string;
}>;

/** The partial unique index whose violation means "this address already has a live application". */
export const ACTIVE_APPLICANT_INDEX = "tenant_applications_active_applicant_key";

/** Each pattern restates a CHECK of `tenant_applications` exactly (0012). */
const COUNTRY = /^[A-Z]{2}$/;
const KZ_BIN = /^[0-9]{12}$/;
const SLUG = /^[a-z0-9]+(-[a-z0-9]+)*$/;
const SLUG_MAX = 63;
const LEGAL_NAME_MAX = 256;
const IDENTIFIER_MAX = 64;
const TRANSACTION_TIMEOUT_MS = 5_000;
const MAX_TTL_MS = 31_536_000_000;

/** Characters, not UTF-16 units: `length()` in the CHECK counts code points. */
function charLength(value: string): number {
  return Array.from(value).length;
}

/** The register's `safeText`: 1..max characters, no control, bidi or invisible character. */
function safeText(value: string, max: number): boolean {
  const length = charLength(value);
  return length >= 1 && length <= max && isSafeText(value, false);
}

/** An own, string-valued property, trimmed. A getter is not called and a prototype is not walked. */
function textOf(input: unknown, key: IntakeField): string | undefined {
  if (typeof input !== "object" || input === null) {
    return undefined;
  }
  const value: unknown = Object.getOwnPropertyDescriptor(input, key)?.value;
  return typeof value === "string" ? value.trim() : undefined;
}

export type ParseResult =
  | { readonly ok: true; readonly application: IntakeApplication }
  | { readonly ok: false; readonly errors: FieldErrors };

/**
 * The application as the register would accept it, or every field that is wrong — all of them,
 * so the screen can list them at once. Pure: no clock, no database.
 */
export function parseApplication(input: unknown): ParseResult {
  const errors: Partial<Record<IntakeField, IntakeFieldError>> = {};

  const rawSub = textOf(input, "applicantSub");
  const applicantSub = canonicalSubject(rawSub);
  // `canonicalSubject` trims; the register refuses any space inside, so this does too.
  if (applicantSub === undefined || /\s/u.test(applicantSub)) {
    errors.applicantSub = "email";
  }

  const orgLegalName = textOf(input, "orgLegalName");
  if (orgLegalName === undefined || !safeText(orgLegalName, LEGAL_NAME_MAX)) {
    errors.orgLegalName = "legal_name";
  }

  const orgCountry = textOf(input, "orgCountry");
  if (orgCountry === undefined || !COUNTRY.test(orgCountry)) {
    errors.orgCountry = "country";
  }

  const type = textOf(input, "orgIdentifierType");
  const orgIdentifierType = type === "kz_bin" || type === "generic" ? type : undefined;
  if (orgIdentifierType === undefined) {
    errors.orgIdentifierType = "identifier_type";
  }

  const orgIdentifierValue = textOf(input, "orgIdentifierValue");
  if (orgIdentifierType === "generic") {
    if (orgIdentifierValue === undefined || !safeText(orgIdentifierValue, IDENTIFIER_MAX)) {
      errors.orgIdentifierValue = "identifier_text";
    }
  } else if (orgIdentifierValue === undefined || !KZ_BIN.test(orgIdentifierValue)) {
    // An unknown type is judged as a BIN: it is the form's default, and its error says how.
    errors.orgIdentifierValue = "bin_digits";
  }

  const requestedWorkspaceSlug = textOf(input, "requestedWorkspaceSlug");
  if (
    requestedWorkspaceSlug === undefined ||
    requestedWorkspaceSlug.length > SLUG_MAX ||
    !SLUG.test(requestedWorkspaceSlug)
  ) {
    errors.requestedWorkspaceSlug = "slug";
  }

  if (
    applicantSub === undefined ||
    orgLegalName === undefined ||
    orgCountry === undefined ||
    orgIdentifierType === undefined ||
    orgIdentifierValue === undefined ||
    requestedWorkspaceSlug === undefined ||
    Object.keys(errors).length > 0
  ) {
    return Object.freeze({ ok: false, errors: Object.freeze(errors) });
  }
  return Object.freeze({
    ok: true,
    application: Object.freeze({
      applicantSub,
      orgLegalName,
      orgCountry,
      orgIdentifierType,
      orgIdentifierValue,
      requestedWorkspaceSlug,
    }),
  });
}

function refused(code: "already_applied" | "unavailable"): IntakeResult {
  return Object.freeze({ ok: false, code });
}

function invalid(errors: FieldErrors): IntakeResult {
  const fieldErrors: Record<string, string> = {};
  for (const [field, error] of Object.entries(errors)) {
    fieldErrors[field] = FIELD_ERROR_TEXT[error];
  }
  return Object.freeze({
    ok: false,
    code: "invalid_input",
    errors,
    fieldErrors: Object.freeze(fieldErrors),
  });
}

/** One line for the operator: the SQLSTATE, never the message, which carries the parameters. */
function diagnose(error: unknown): void {
  process.stderr.write(
    `${JSON.stringify({ application_intake_unavailable: true, sqlstate: sqlStateOf(error) ?? null })}\n`,
  );
}

/** Creates one undecided application. Never throws. */
export async function submitApplication(deps: IntakeDeps, input: unknown): Promise<IntakeResult> {
  const parsed = parseApplication(input);
  if (!parsed.ok) {
    return invalid(parsed.errors);
  }
  const application = parsed.application;

  const id = prefixedId("app_", deps.random);
  const now = instantOf(deps.clock);
  const ttl = deps.ttlMs;
  if (
    id === undefined ||
    now === undefined ||
    !Number.isSafeInteger(ttl) ||
    ttl <= 0 ||
    ttl > MAX_TTL_MS
  ) {
    return refused("unavailable");
  }
  const createdAt = new Date(now);
  const expiresAt = new Date(now + ttl);
  if (Number.isNaN(expiresAt.getTime())) {
    return refused("unavailable");
  }

  try {
    await deps.db.transaction(async (tx) => {
      const timeout = sql.raw(`'${String(TRANSACTION_TIMEOUT_MS)}ms'`);
      await tx.execute(sql`SET LOCAL lock_timeout = ${timeout}`);
      await tx.execute(sql`SET LOCAL statement_timeout = ${timeout}`);
      // The ten columns 0016 grants, and not one more: see the module comment.
      await tx.execute(sql`INSERT INTO tenant_applications (
          id, applicant_sub, org_legal_name, org_country, org_identifier_type,
          org_identifier_value, requested_workspace_slug, state, created_at, expires_at
        ) VALUES (
          ${id}, ${application.applicantSub}, ${application.orgLegalName},
          ${application.orgCountry}, ${application.orgIdentifierType},
          ${application.orgIdentifierValue}, ${application.requestedWorkspaceSlug},
          'collecting', ${createdAt}, ${expiresAt}
        )`);
    });
  } catch (error) {
    if (sqlStateOf(error) === "23505" && constraintOf(error) === ACTIVE_APPLICANT_INDEX) {
      return refused("already_applied");
    }
    diagnose(error);
    return refused("unavailable");
  }
  return Object.freeze({ ok: true, applicationId: id });
}
