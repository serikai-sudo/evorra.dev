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
