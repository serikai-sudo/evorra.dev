import type { IdentitySigner, IdentityVerifier } from "@mcpshield/identity";
import { z } from "zod";

import { openEnvelope, sealEnvelope } from "./signed-envelope";

/**
 * The token in an applicant's status link, `/apply/status/<token>`.
 *
 * There is no mail in an air-gapped perimeter, so a company that applies at `/apply` cannot be told
 * the outcome. It is handed a link instead, once, on the screen that confirms the submission, and
 * that link opens a page reading the one application it names.
 *
 * **Bound to one application, and deliberately without an expiry.** The payload is the application
 * id and nothing else, signed. A holder cannot change the id without the key, so the link opens
 * exactly one application and no guess or edit reaches another. An expiry would protect nothing
 * that binding does not already protect: the page shows a status, never a credential, and the
 * applicant needs it before the decision, at the decision and after it, for as long as the register
 * keeps the row. What the link does mean is that whoever holds it sees that one status; the page
 * says so.
 *
 * The id inside is readable (the body is base64url of canonical JSON, not encrypted). That is the
 * same reference the submit screen shows the applicant, so the token discloses nothing they were
 * not already given.
 *
 * Signed with the operator session key under a domain prefix of its own, as the claim enrolment
 * and the OAuth transient are, so none of the three can be presented as another. The session key
 * rather than the evidence key: a status link is not evidence for a regulator, and a public page
 * must not hold the key that signs passports. Rotating the session key invalidates every status
 * link already handed out; the applicant keeps the reference.
 */

export const APPLICATION_STATUS_DOMAIN = "evorra-control-plane/application-status-v1\n";

/** The register's id shape, the same CHECK `tenant_applications_id_shape` enforces. */
const APPLICATION_ID = /^app_[A-Za-z0-9_-]{22}$/;

export type ApplicationStatusPayload = { readonly applicationId: string };

const statusPayloadSchema: z.ZodType<ApplicationStatusPayload> = z.strictObject({
  applicationId: z.string().regex(APPLICATION_ID),
});

export type MintedStatusToken =
  { readonly ok: true; readonly token: string } | { readonly ok: false };
export type OpenedStatusToken =
  { readonly ok: true; readonly applicationId: string } | { readonly ok: false };

const NOT_MINTED: MintedStatusToken = Object.freeze({ ok: false });
const NOT_OPENED: OpenedStatusToken = Object.freeze({ ok: false });

/**
 * A link token for one application, or nothing. Refuses rather than throws: an id that could not
 * have come from the register means no link, not a link nobody can open.
 */
export function mintApplicationStatusToken(input: {
  readonly applicationId: string;
  readonly signer: IdentitySigner;
}): MintedStatusToken {
  const payload = { applicationId: input.applicationId };
  if (!statusPayloadSchema.safeParse(payload).success) {
    return NOT_MINTED;
  }
  try {
    return Object.freeze({
      ok: true,
      token: sealEnvelope(APPLICATION_STATUS_DOMAIN, payload, input.signer),
    });
  } catch {
    return NOT_MINTED;
  }
}

/**
 * The application a token names, or nothing. One refusal for every reason, forged, minted for
 * another step, or malformed, because the page answers all of them with the same sentence.
 */
export function openApplicationStatusToken(input: {
  readonly token: unknown;
  readonly verifier: IdentityVerifier;
}): OpenedStatusToken {
  const opened = openEnvelope(
    APPLICATION_STATUS_DOMAIN,
    input.token,
    input.verifier,
    statusPayloadSchema,
  );
  if (!opened.ok) {
    return NOT_OPENED;
  }
  return Object.freeze({ ok: true, applicationId: opened.payload.applicationId });
}
