"use server";

import { headers } from "next/headers";

import {
  DEFAULT_APPLICATION_TTL_MS,
  readAdmissionPlatformId,
  readApplicationTtlMs,
  readDatabaseConfig,
} from "@/env";
import { runAdmissionPipeline } from "@/lib/admission-pipeline";
import { parseApplication, submitApplication } from "@/lib/application-intake";
import { mintApplicationStatusToken } from "@/lib/application-status-token";
import { statusLinkFor } from "@/lib/apply-status-view";
import { type ApplyState, type ApplyValues, OTHER_COUNTRY } from "@/lib/apply-view";
import { admissionDatabase, intakeDatabase } from "@/lib/backend";
import { getOperatorAuth } from "@/lib/operator-auth";
import { APPLY_ADDRESS_LIMIT, APPLY_LIMIT, createRateLimiter } from "@/lib/rate-limit";

/**
 * Submitting a public application.
 *
 * A POST endpoint with no session in front of it — the applicant is a company nobody here has met,
 * which is the point — and the first one that writes to the database for anybody. So it is
 * bounded twice and holds nothing it does not need:
 * 1. the forwarded address is counted before the form is read;
 * 2. the configuration is read; a database or lifetime that is missing or malformed is `unavailable`;
 * 3. the form is parsed, and a malformed one is answered field by field with nothing written;
 * 4. the canonical address is counted, so asking "does this address have an application" costs
 *    the asker a slot;
 * 5. the writer inserts through `evorra_intake`, the role that can do nothing else;
 * 6. on success the admissions pipeline runs on the new application at once
 *    (`admission-pipeline.ts`, the same pass a reviewer's "Re-run orchestrate" makes): the three
 *    collectors and the policy decide it, and an approval by the policy provisions the workspace
 *    with nobody pressing anything. It is handed only the id the writer minted, never a field of
 *    the form. A pipeline that cannot run, or that defers, leaves the application collecting for a
 *    reviewer; the submission stands either way and the answer to the applicant does not change;
 * 7. the application id is signed into a status link (`application-status-token.ts`) with the
 *    operator session key, and the link shows whatever the pipeline decided. No key means no link,
 *    never an invented one: the submission still succeeded, and the screen says the link is
 *    unavailable.
 *
 * Nothing here is logged: the address and the registration number are in every request.
 */

const networkLimiter = createRateLimiter(APPLY_LIMIT);
const addressLimiter = createRateLimiter(APPLY_ADDRESS_LIMIT);

type Caller = Readonly<{ key: string; origin: string }>;

/**
 * The caller's forwarded address, for the counter, and the origin the status link is built on;
 * `undefined` when the request context cannot be read. The origin comes from a header, so
 * `statusLinkFor` keeps it only when it is a trusted one.
 */
async function callerOf(): Promise<Caller | undefined> {
  try {
    const header = await headers();
    const proto = header.get("x-forwarded-proto") === "https" ? "https" : "http";
    return {
      key: header.get("x-forwarded-for")?.split(",")[0]?.trim() ?? "local",
      origin: `${proto}://${header.get("host") ?? ""}`,
    };
  } catch {
    return undefined;
  }
}

/** The link for a fresh application, or `undefined` when this deployment cannot sign one. */
function statusLinkOf(applicationId: string, origin: string): string | undefined {
  const auth = getOperatorAuth();
  if (!auth.ok) {
    return undefined;
  }
  const minted = mintApplicationStatusToken({ applicationId, signer: auth.signer });
  return minted.ok ? statusLinkFor(origin, minted.token) : undefined;
}

/**
 * Runs the pipeline on an application this request has just written. Whatever happens here, the
 * submission already succeeded: a missing or malformed platform id, a policy engine that did not
 * load, a deferral or a refusal all leave the application collecting for a reviewer, and none of
 * them changes what the applicant is told. Nothing is logged.
 */
async function screen(databaseUrl: string, applicationId: string): Promise<void> {
  const platform = readAdmissionPlatformId(process.env);
  if (platform.kind !== "present") {
    return;
  }
  try {
    await runAdmissionPipeline(
      { db: admissionDatabase(databaseUrl), platformId: platform.value },
      applicationId,
    );
  } catch {
    // The pipeline does not throw; a handle that fails to open is the reviewer's to retry.
  }
}

function text(form: FormData, name: string): string {
  const value = form.get(name);
  return typeof value === "string" ? value : "";
}

/** What was typed, as typed, to put back into the form: React resets it after an action. */
function valuesOf(form: FormData): ApplyValues {
  return Object.freeze({
    applicantSub: text(form, "applicantSub"),
    orgLegalName: text(form, "orgLegalName"),
    orgCountryChoice: text(form, "orgCountryChoice"),
    orgCountryOther: text(form, "orgCountryOther"),
    orgIdentifierType: text(form, "orgIdentifierType"),
    orgIdentifierValue: text(form, "orgIdentifierValue"),
    requestedWorkspaceSlug: text(form, "requestedWorkspaceSlug"),
  });
}

/** The writer's input: the country is the typed code only when the list said "Other…". */
function applicationOf(values: ApplyValues): Record<string, string> {
  return {
    applicantSub: values.applicantSub,
    orgLegalName: values.orgLegalName,
    orgCountry:
      values.orgCountryChoice === OTHER_COUNTRY ? values.orgCountryOther : values.orgCountryChoice,
    orgIdentifierType: values.orgIdentifierType,
    orgIdentifierValue: values.orgIdentifierValue,
    requestedWorkspaceSlug: values.requestedWorkspaceSlug,
  };
}

export async function submitApplicationAction(
  _previous: ApplyState,
  form: FormData,
): Promise<ApplyState> {
  const values = valuesOf(form);

  const caller = await callerOf();
  if (caller === undefined) {
    // A request this server cannot see is not one more unbounded caller.
    return Object.freeze({ status: "unavailable", values });
  }
  const byNetwork = networkLimiter.take(caller.key);
  if (!byNetwork.allowed) {
    return Object.freeze({ status: "rate_limited", values, retryAfterMs: byNetwork.retryAfterMs });
  }

  const database = readDatabaseConfig(process.env);
  const ttl = readApplicationTtlMs(process.env);
  if (database.kind !== "present" || ttl.kind === "invalid") {
    return Object.freeze({ status: "unavailable", values });
  }

  const application = applicationOf(values);
  const parsed = parseApplication(application);
  if (!parsed.ok) {
    return Object.freeze({ status: "invalid_input", values, fieldErrors: parsed.errors });
  }
  const byAddress = addressLimiter.take(parsed.application.applicantSub);
  if (!byAddress.allowed) {
    return Object.freeze({ status: "rate_limited", values, retryAfterMs: byAddress.retryAfterMs });
  }

  const outcome = await submitApplication(
    {
      db: intakeDatabase(database.value),
      clock: Date.now,
      ttlMs: ttl.kind === "present" ? ttl.value : DEFAULT_APPLICATION_TTL_MS,
    },
    application,
  );
  if (outcome.ok) {
    await screen(database.value, outcome.applicationId);
    const statusLink = statusLinkOf(outcome.applicationId, caller.origin);
    return Object.freeze(
      statusLink === undefined
        ? { status: "submitted", values, applicationId: outcome.applicationId }
        : { status: "submitted", values, applicationId: outcome.applicationId, statusLink },
    );
  }
  switch (outcome.code) {
    case "invalid_input":
      return Object.freeze({ status: "invalid_input", values, fieldErrors: outcome.errors });
    case "already_applied":
      return Object.freeze({ status: "already_applied", values });
    case "unavailable":
      return Object.freeze({ status: "unavailable", values });
  }
}
