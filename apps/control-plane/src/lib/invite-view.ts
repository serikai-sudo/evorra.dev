import type { CreateInviteResult, InvitableRole } from "./invite-link";

/**
 * What the invite panel says, as a function of what the register answered and nothing else.
 *
 * The admin picks an address and a role; the person they invite sets their own password and
 * enrols their own authenticator. That is the whole point of the screen, so the copy says it in
 * the place the button is, rather than leaving it to a comment: whoever invites cannot afterwards
 * sign in as the person they invited, which is what makes two approvers two people.
 */

/** Every way `createInvite` can refuse, taken from the writer so the two cannot drift. */
export type InviteRefusal = Extract<CreateInviteResult, { readonly ok: false }>["code"];

export type InviteState =
  | { readonly status: "idle" }
  | { readonly status: "refused"; readonly code: InviteRefusal }
  | {
      readonly status: "created";
      /** The one-time link, assembled once and held nowhere else. */
      readonly link: string;
      readonly sub: string;
      /** ISO 8601, formatted for the screen by `utcInstant`. */
      readonly expiresAt: string;
    };

/**
 * One sentence per refusal, keyed by the closed union, so a new code in the writer is a type
 * error here until it has words. Every one names what was or was not created, and none of them
 * repeats the address or any other value back.
 */
export const INVITE_TEXT: Readonly<Record<InviteRefusal, string>> = {
  forbidden: "Only an admin may invite somebody. Nothing was created.",
  invalid_email: "That is not an address this register can hold. Nothing was created.",
  invalid_role: "That role cannot be handed out by an invitation. Nothing was created.",
  already_member: "Somebody with that address already has an account.",
  pending_exists:
    "That address already has an invitation nobody has used yet. Ask them to use it, or wait for it to lapse.",
  unavailable: "The register is unavailable. Nothing was created.",
};

export const INVITE_TONE: Readonly<Record<InviteRefusal, "warn" | "err">> = {
  forbidden: "err",
  invalid_email: "err",
  invalid_role: "err",
  already_member: "warn",
  pending_exists: "warn",
  unavailable: "err",
};

export type RoleChoice = {
  readonly role: InvitableRole;
  readonly title: string;
  readonly summary: string;
};

/** The two roles an invitation may carry, in the order the form offers them. */
export const ROLE_CHOICES: readonly RoleChoice[] = Object.freeze([
  Object.freeze({
    role: "reviewer",
    title: "Reviewer",
    summary: "Reads the register and the regulator reports. Changes nothing.",
  }),
  Object.freeze({
    role: "operator",
    title: "Operator",
    summary: "Proposes and approves policy versions. Second factor required.",
  }),
]);

/**
 * Why `admin` is not on the list. It is shown, because an admin looking for it deserves an answer
 * rather than silence — but as a line of prose with no control behind it, so there is no form
 * field that could carry the value even from a console. The register refuses it too.
 */
export const ADMIN_CHOICE = Object.freeze({
  title: "Admin",
  summary: "Not invited directly. Promoted later by two admins, so that four eyes stay four.",
});

export const INVITE_HEADING = "Invite a member";

export const INVITE_LEAD =
  "You pick the address and the role. They set their own password and authenticator from the link, so you never see either secret.";

export const CREATED_HEADING = "Invitation created: send this one-time link";

export const CREATED_NOTE =
  "Shown only here: copy it now and send it over a channel you trust. It works once, and whoever opens it sets their own password and enrols their own authenticator.";

/** The audit record this press appended, named so the screen and the chain agree. */
export const CREATED_EVENT = "operator_invited";

/** The token as the writer issues it: 32 random bytes, base64url, no padding. */
const TOKEN = /^[A-Za-z0-9_-]{43}$/u;

/**
 * `https://host[:port]`, or `http://` on loopback for a console somebody runs locally. Nothing
 * else: no credentials, no path, no query, no fragment — the same rule `GOOGLE_REDIRECT_URI`
 * follows, for the same reason.
 */
const ORIGIN =
  /^(?:https:\/\/(?!-)[a-z0-9-]{1,63}(?:\.(?!-)[a-z0-9-]{1,63})*|http:\/\/(?:127\.0\.0\.1|localhost))(?::[1-9][0-9]{0,4})?$/u;

/**
 * The link to hand over. The origin comes from the request, which is to say from a header, so a
 * malformed one yields the path alone rather than a link that points somewhere unintended: an
 * admin who copies a link copies it to somebody who will type their password into it.
 */
export function inviteLinkFor(origin: unknown, token: unknown): string {
  if (typeof token !== "string" || !TOKEN.test(token)) {
    return "";
  }
  const path = `/claim/${token}`;
  const trusted = trustedOrigin(origin);
  return trusted === undefined ? path : `${trusted}${path}`;
}

/**
 * The origin to put in front of a link this console hands to somebody, or `undefined` when the
 * header it came from does not pass `ORIGIN`. Shared by every link a person copies off a screen
 * (an invitation, an applicant's status link), so they cannot disagree on what is trusted.
 */
export function trustedOrigin(origin: unknown): string | undefined {
  return typeof origin === "string" && ORIGIN.test(origin.toLowerCase()) ? origin : undefined;
}
