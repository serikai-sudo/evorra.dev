import type { ClaimInviteResult, InvitableRole, PendingInvite } from "./invite-link";
import type { QrMatrix } from "./qr-view";

/**
 * What the claim page shows, as a function of what the register answered and what this console
 * could mint — and nothing else, so a unit test can pin every state without a request.
 *
 * Not one runtime import, on purpose: the form is a client component, and it reads this module's
 * words. An import of `@mcpshield/identity` here reached its barrel, and through it security-ir,
 * policy-engine and Cedar's WASM — a browser bundle that cannot even be built. So the page
 * assembles the `otpauth://` URI with the identity helper and hands it over; this file names the
 * issuer and nothing more.
 *
 * The page exists so that the person who will use an account is the only person who ever knows
 * its password and its authenticator key. That is why the admin who invited them is nowhere on
 * this screen and why nothing here is re-readable afterwards.
 */

/** Everything `claimInvite` can refuse, plus the one thing this screen decides for itself. */
export type ClaimRefusal =
  Extract<ClaimInviteResult, { readonly ok: false }>["code"] | "password_mismatch";

export type ClaimState =
  { readonly status: "idle" } | { readonly status: "refused"; readonly code: ClaimRefusal };

/** Lives here rather than beside the action: a `"use server"` module may export only functions. */
export const CLAIM_IDLE: ClaimState = Object.freeze({ status: "idle" });

/**
 * The one sentence for a link that will never work: absent, lapsed, already spent, or a register
 * this console cannot reach. They are deliberately one sentence — telling a stranger holding a
 * URL which of those it is would answer a question they have no business asking.
 */
export const TERMINAL_COPY = "This invitation link is no longer valid or has expired.";

export const TERMINAL_HEADING = "This link cannot be used";

export const CLAIM_HEADING = "Set up your account";

export const CLAIM_LEAD =
  "Choose your own password and add a second factor. Only you will know them: the admin who invited you never sees either.";

/**
 * How to get the key into an authenticator, with the square. The camera is named first because it
 * is the way nobody mistypes a key, and the two written forms stay as the fallback.
 */
export const SEED_LEAD =
  "Scan the square with Google Authenticator, Authy or 1Password. If a camera is not an option, type the key in or paste the setup link.";

/**
 * The same, for a render where the square could not be encoded. It names only what is on the
 * screen: a lead promising a square that was not drawn is the same lie as the one this step
 * removed, told the other way round.
 */
export const SEED_LEAD_TEXT_ONLY =
  "Add the key to Google Authenticator, Authy or 1Password by typing it in, or by pasting the setup link.";

export const PASSWORD_HINT = "12 characters or more.";

export const CODE_HINT = "The code changes every 30 seconds.";

export const CLAIM_FOOTER =
  "The admin who invited you never sees your password or your authenticator key. Activating writes operator_activated to the audit chain, and the link stops working.";

/**
 * One sentence per refusal, keyed by the closed union so a new code is a type error until it has
 * words. `invalid_enrollment` is the only one that has to tell the visitor what to do: the key on
 * the page is only offered for fifteen minutes, because it is signed and bound to this one
 * invitation, so a form left open past that needs the page again — and the key with it.
 */
export const CLAIM_TEXT: Readonly<Record<ClaimRefusal, string>> = {
  password_mismatch: "Those two passwords are not the same.",
  invalid_or_expired: TERMINAL_COPY,
  invalid_enrollment:
    "The key on this page is no longer the one being enrolled, or too long has passed. Reload this page and add the key it shows you then.",
  totp_mismatch:
    "That code does not match the key on this page. Check your device's clock and enter the code it shows now.",
  weak_password: "Choose a password of at least 12 characters.",
  already_member: "An account with this address already exists. Sign in with it instead.",
  already_claimed: "This link has already been used.",
  unavailable: "The register is unavailable right now. No account was created.",
};

export const CLAIM_TONE: Readonly<Record<ClaimRefusal, "warn" | "err">> = {
  password_mismatch: "err",
  invalid_or_expired: "err",
  invalid_enrollment: "warn",
  totp_mismatch: "err",
  weak_password: "err",
  already_member: "warn",
  already_claimed: "warn",
  unavailable: "err",
};

/** The issuer an authenticator shows beside the account, as `otpauth://` carries it. */
export const CLAIM_ISSUER = "evorra";

/**
 * The name of the square for a reader who cannot see it. It says where the same key is in words
 * rather than describing the picture, because that is the only part of it anybody can act on — and
 * it names no secret: an accessible name is read aloud in rooms with other people in them.
 */
export const QR_LABEL =
  "Setup code for your authenticator. The same key is written out below as text.";

const ROLE_RANK: Readonly<Record<InvitableRole, number>> = { reviewer: 0, operator: 1 };

const ROLE_LABEL: Readonly<Record<InvitableRole, string>> = {
  reviewer: "Reviewer",
  operator: "Operator",
};

/**
 * The role this invitation carries, in words. An invitation holds one role today and the column
 * allows two, so the strongest wins: naming the weaker one would understate what is being handed
 * over, on the screen where somebody accepts it.
 */
export function roleLabel(roles: readonly InvitableRole[]): string {
  let strongest: InvitableRole | undefined;
  for (const role of roles) {
    if (strongest === undefined || ROLE_RANK[role] > ROLE_RANK[strongest]) {
      strongest = role;
    }
  }
  return strongest === undefined ? "–" : ROLE_LABEL[strongest];
}

/** The key in groups of four, which is how it is typed into an authenticator. */
export function groupedSeed(secret: string): string {
  return (secret.match(/.{1,4}/gu) ?? []).join(" ");
}

/**
 * What this console minted for this one invitation when the page was rendered. `uri` is built by
 * the page with `totpEnrollmentUri`, and `qr` is that same URI encoded by the page with
 * `encodeQrMatrix`, so the one helper that assembles an `otpauth://` string and the encoder that
 * reads it both stay on the server and this module keeps no runtime dependency.
 *
 * `qr` is a required key with a nullable value rather than an optional one: every render has an
 * answer about the square, and `undefined` is that answer when the encoder refused.
 */
export type ClaimEnrolment = {
  readonly secret: string;
  readonly envelope: string;
  readonly uri: string;
  readonly qr: QrMatrix | undefined;
};

export type ClaimPageView =
  /** The deployment has no operator keys, so nothing here could be verified afterwards. */
  | { readonly kind: "keys_not_set" }
  /** No usable invitation, for any of the reasons a visitor is not told apart. */
  | { readonly kind: "terminal" }
  | {
      readonly kind: "form";
      readonly sub: string;
      readonly role: string;
      readonly secret: string;
      readonly grouped: string;
      readonly uri: string;
      readonly envelope: string;
      /** The setup link as modules, or nothing when the encoder refused to draw it. */
      readonly qr: QrMatrix | undefined;
    };

/**
 * The page's decision, made once. A missing enrolment is terminal and not an empty form: the
 * envelope is what proves at submit time that the key came from here, so a form without one could
 * not succeed, and a form that cannot succeed must not ask for a password.
 */
export function claimPageView(input: {
  readonly keysConfigured: boolean;
  readonly invite: PendingInvite | undefined;
  readonly enrolment: ClaimEnrolment | undefined;
}): ClaimPageView {
  if (!input.keysConfigured) {
    return Object.freeze({ kind: "keys_not_set" as const });
  }
  const { invite, enrolment } = input;
  if (invite === undefined || enrolment === undefined) {
    return Object.freeze({ kind: "terminal" as const });
  }
  return Object.freeze({
    kind: "form" as const,
    sub: invite.sub,
    role: roleLabel(invite.roles),
    secret: enrolment.secret,
    grouped: groupedSeed(enrolment.secret),
    uri: enrolment.uri,
    envelope: enrolment.envelope,
    qr: enrolment.qr,
  });
}
