import type { AuthMode } from "./auth-mode";

/**
 * What the sign-in page says and offers, as a function of the mode and nothing else. Kept out of
 * the page so a unit test can pin the operator sentence: the bank's deployment must render the
 * page it rendered before hosted mode existed, word for word.
 */

export const OPERATOR_COPY = "Operator accounts only. There is no self service here.";

export const HOSTED_COPY =
  "Reviewer access is self service here. Operators still sign in with a password and a second factor.";

/** One sentence for every way the Google round trip can end short of a session. */
export const GOOGLE_FAILED =
  "Sign in with Google did not complete. Try again, or use your password.";

/**
 * The keys that sign sessions are not set. The page sees this for itself before any form is
 * shown, and it is the one cause it can name: plain words, and never the name of a setting.
 */
export const KEYS_NOT_SET_COPY =
  "Sign-in is switched off on this deployment: its security keys have not been set up yet. Ask the administrator who runs it.";

/**
 * An action answered that the deployment cannot sign anyone in. The action does not say which
 * part is missing, so neither does this sentence.
 */
export const NOT_READY_COPY =
  "Sign-in is switched off on this deployment: it is not fully set up yet. Ask the administrator who runs it.";

/**
 * Shown once, after an invitation has been claimed. Not part of `signInView`: it does not depend
 * on the mode, and the bank's deployment shows it for the same reason the hosted one does.
 */
export const CLAIMED_COPY =
  "Account ready. Sign in with the password you just chose and a code from your authenticator.";

export type SignInView = {
  readonly copy: string;
  readonly google: boolean;
  readonly signup: boolean;
  readonly problem: string | undefined;
};

export function signInView(mode: AuthMode, googleFailed: boolean): SignInView {
  if (mode.kind === "operator") {
    // Whatever the query string says: there is no Google here to have failed.
    return Object.freeze({ copy: OPERATOR_COPY, google: false, signup: false, problem: undefined });
  }
  return Object.freeze({
    copy: HOSTED_COPY,
    google: mode.google !== undefined,
    signup: true,
    problem: googleFailed ? GOOGLE_FAILED : undefined,
  });
}
