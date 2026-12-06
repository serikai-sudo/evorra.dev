import type { EnvSource } from "@mcpshield/config/env";

import {
  readGoogleConfig,
  readOAuthEndpointOverride,
  readSignupAllowedDomains,
  type GoogleOAuthEnv,
} from "@/env";

/**
 * Which of the two sign-in contours this process runs.
 *
 * Operator mode is the default and the only mode a bank's deployment ever runs: operator accounts
 * with a password and a second factor, created by an admin, and not a single request leaving the
 * process. Hosted mode is the public demo: the same operator accounts, plus "Continue with Google"
 * and email self-signup, both of which create `reviewer` accounts and nothing more.
 *
 * The mode is a function of the environment and nothing else, read once per process. The rule is
 * deliberately blunt: `AUTH_PUBLIC_SIGNUP` must be exactly `1`, and if any hosted variable is set
 * but malformed the process runs in operator mode. A misconfigured demo therefore shows the
 * stricter page, never a half-open one, and the values at fault never leave this module.
 */

export type GoogleEndpoints = {
  readonly authorize: string;
  readonly token: string;
  readonly userinfo: string;
};

export type GoogleOAuthConfig = GoogleOAuthEnv & { readonly endpoints: GoogleEndpoints };

export type AuthMode =
  | { readonly kind: "operator" }
  | {
      readonly kind: "hosted";
      /** Present only when the three `GOOGLE_*` variables are set and parse. */
      readonly google: GoogleOAuthConfig | undefined;
      /** Set, both self-service paths refuse an address outside these domains. */
      readonly allowedDomains: readonly string[] | undefined;
    };

/** Google's OpenID Connect endpoints; the only hosts hosted mode ever contacts. */
export const GOOGLE_ENDPOINTS: GoogleEndpoints = Object.freeze({
  authorize: "https://accounts.google.com/o/oauth2/v2/auth",
  token: "https://oauth2.googleapis.com/token",
  userinfo: "https://openidconnect.googleapis.com/v1/userinfo",
});

const OPERATOR: AuthMode = Object.freeze({ kind: "operator" });

export function readAuthMode(source: EnvSource): AuthMode {
  if (source["AUTH_PUBLIC_SIGNUP"] !== "1") {
    return OPERATOR;
  }
  const google = readGoogleConfig(source);
  const domains = readSignupAllowedDomains(source);
  const override = readOAuthEndpointOverride(source);
  if (google.kind === "invalid" || domains.kind === "invalid" || override.kind === "invalid") {
    return OPERATOR;
  }
  const endpoints: GoogleEndpoints =
    override.kind === "present"
      ? Object.freeze({
          authorize: `${override.value}/o/oauth2/v2/auth`,
          token: `${override.value}/token`,
          userinfo: `${override.value}/v1/userinfo`,
        })
      : GOOGLE_ENDPOINTS;
  return Object.freeze({
    kind: "hosted",
    google: google.kind === "present" ? Object.freeze({ ...google.value, endpoints }) : undefined,
    allowedDomains: domains.kind === "present" ? domains.value : undefined,
  });
}

let instance: AuthMode | undefined;

/** The mode of this process, decided on first use and never revisited. */
export function getAuthMode(): AuthMode {
  instance ??= readAuthMode(process.env);
  return instance;
}
