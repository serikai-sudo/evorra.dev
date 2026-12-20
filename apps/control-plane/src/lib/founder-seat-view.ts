import type { SeatFounderRefusal } from "./founder-seat";

/**
 * The words of the founder seat on the status page.
 *
 * No runtime import: the form that shows these refusals is a client component, and the writer
 * module behind the type above holds the database and the audit appender. Only the type crosses.
 */

export type FounderRefusal = SeatFounderRefusal | "password_mismatch";

export type FounderState =
  { readonly status: "idle" } | { readonly status: "refused"; readonly code: FounderRefusal };

/** Lives here rather than beside the action: a `"use server"` module may export only functions. */
export const FOUNDER_IDLE: FounderState = Object.freeze({ status: "idle" });

export const FOUNDER_HEADING = "Set up the first operator";

export const FOUNDER_LEAD =
  "Your workspace has no operator yet. Whoever holds this link becomes its first administrator and signs in with the contact address the application was made with.";
export const FOUNDER_TAIL =
  "Choose a password and add an authenticator key. Nobody at evorra sees either, and this form works once.";

export const FOUNDER_FOOTER =
  "Setting up writes operator_activated to your workspace's audit chain, and this form does not appear again. Invite the rest of your team from the console once you are in.";

export const FOUNDER_SUBMIT = "Set up and continue";
export const FOUNDER_PENDING = "Setting up…";

/** The seat was taken: the workspace has a member. */
export const SEAT_TAKEN_NOTE =
  "The first operator of this workspace is set up. Sign in with that account to invite the rest of your team.";

export const SEAT_WINDOW_CLOSED_NOTE =
  "The window to set up the first operator from this link has closed. Ask the platform team to seat one.";

export const SEAT_DISABLED_NOTE =
  "The first operator cannot be set up from this page on this deployment. Ask the platform team to seat one.";

export const SEAT_UNAVAILABLE_NOTE =
  "The register did not answer, so the set-up form is not shown. Try this link again later.";

export const FOUNDER_TEXT: Readonly<Record<FounderRefusal, string>> = Object.freeze({
  invalid_link: "This link does not open an application.",
  not_available:
    "The first operator of this workspace is already set up, or the workspace cannot take one. Nothing was created.",
  expired:
    "The window to set up the first operator from this link has closed. Nothing was created.",
  invalid_enrollment:
    "This set-up form has expired. Reload the page and add the new key to your authenticator.",
  totp_mismatch: "That code does not match the key on this page. Check the time on your device.",
  weak_password: "Choose a password of 12 characters or more.",
  password_mismatch: "The two passwords are different.",
  account_exists:
    "An evorra account already exists for this address, so it cannot be set up here. Ask the platform team to add it to the workspace.",
  unavailable: "Could not set up the account just now. Nothing was created. Try again later.",
});

export const FOUNDER_TONE: Readonly<Record<FounderRefusal, "warn" | "err">> = Object.freeze({
  invalid_link: "err",
  not_available: "warn",
  expired: "warn",
  invalid_enrollment: "warn",
  totp_mismatch: "err",
  weak_password: "err",
  password_mismatch: "err",
  account_exists: "warn",
  unavailable: "warn",
});

export function founderProblem(
  state: FounderState,
): { readonly tone: "warn" | "err"; readonly text: string } | undefined {
  return state.status === "refused"
    ? { tone: FOUNDER_TONE[state.code], text: FOUNDER_TEXT[state.code] }
    : undefined;
}
