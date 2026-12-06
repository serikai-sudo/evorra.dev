import { describe, expect, it } from "vitest";

import type { AuthMode } from "./auth-mode";
import { GOOGLE_FAILED, HOSTED_COPY, OPERATOR_COPY, signInView } from "./sign-in-view";

/**
 * The bank's deployment must render the sign-in page it rendered before hosted mode existed. The
 * operator sentence is pinned here word for word, and the page's extra affordances are pinned off.
 */

const OPERATOR: AuthMode = { kind: "operator" };
const HOSTED_NO_GOOGLE: AuthMode = { kind: "hosted", google: undefined, allowedDomains: undefined };
const HOSTED_GOOGLE: AuthMode = {
  kind: "hosted",
  google: {
    clientId: "id",
    clientSecret: "secret",
    redirectUri: "https://demo.evorra.example/api/auth/google/callback",
    endpoints: {
      authorize: "https://a.example",
      token: "https://t.example",
      userinfo: "https://u.example",
    },
  },
  allowedDomains: undefined,
};

describe("the sign-in view", () => {
  it("in operator mode says exactly what it said before, and offers nothing else", () => {
    const view = signInView(OPERATOR, false);
    expect(view).toEqual({
      copy: "Operator accounts only. There is no self service here.",
      google: false,
      signup: false,
      problem: undefined,
    });
    expect(OPERATOR_COPY).toBe("Operator accounts only. There is no self service here.");
    expect(Object.isFrozen(view)).toBe(true);
  });

  it("in operator mode ignores a Google failure flag: there is no Google to have failed", () => {
    expect(signInView(OPERATOR, true).problem).toBeUndefined();
    expect(signInView(OPERATOR, true).copy).toBe(OPERATOR_COPY);
  });

  it("in hosted mode offers sign up, and Google only when Google is configured", () => {
    expect(signInView(HOSTED_NO_GOOGLE, false)).toEqual({
      copy: HOSTED_COPY,
      google: false,
      signup: true,
      problem: undefined,
    });
    expect(signInView(HOSTED_GOOGLE, false).google).toBe(true);
    expect(signInView(HOSTED_GOOGLE, false).signup).toBe(true);
  });

  it("in hosted mode shows one generic sentence for a failed Google round trip", () => {
    expect(signInView(HOSTED_GOOGLE, true).problem).toBe(GOOGLE_FAILED);
    expect(GOOGLE_FAILED).not.toMatch(/state|token|code|verifier|secret|email/iu);
  });
});
