import { describe, expect, it } from "vitest";

import { GOOGLE_ENDPOINTS, readAuthMode } from "./auth-mode";

/**
 * The mode is one rule over the environment. What is pinned: the default is operator mode, only
 * the literal `1` opts in, and a hosted variable that is set but malformed puts the process back
 * in operator mode rather than in a half-configured hosted one.
 */

const GOOGLE = {
  GOOGLE_CLIENT_ID: "1234-abc.apps.googleusercontent.com",
  GOOGLE_CLIENT_SECRET: "GOCSPX-not-a-real-secret",
  GOOGLE_REDIRECT_URI: "https://demo.evorra.example/api/auth/google/callback",
};

describe("the sign-in mode", () => {
  it("is operator mode when nothing is set", () => {
    const mode = readAuthMode({});
    expect(mode).toEqual({ kind: "operator" });
    expect(Object.isFrozen(mode)).toBe(true);
  });

  it("is operator mode for every spelling of the flag but the literal 1", () => {
    for (const value of ["true", "yes", "on", "1 ", " 1", "01", "0", "", "TRUE", "enabled"]) {
      expect(readAuthMode({ AUTH_PUBLIC_SIGNUP: value, ...GOOGLE }), JSON.stringify(value)).toEqual(
        { kind: "operator" },
      );
    }
  });

  it("is hosted mode with neither Google nor an allowlist when only the flag is set", () => {
    expect(readAuthMode({ AUTH_PUBLIC_SIGNUP: "1" })).toEqual({
      kind: "hosted",
      google: undefined,
      allowedDomains: undefined,
    });
  });

  it("carries Google's real endpoints when the three variables parse", () => {
    const mode = readAuthMode({ AUTH_PUBLIC_SIGNUP: "1", ...GOOGLE });
    expect(mode).toEqual({
      kind: "hosted",
      google: {
        clientId: GOOGLE.GOOGLE_CLIENT_ID,
        clientSecret: GOOGLE.GOOGLE_CLIENT_SECRET,
        redirectUri: GOOGLE.GOOGLE_REDIRECT_URI,
        endpoints: GOOGLE_ENDPOINTS,
      },
      allowedDomains: undefined,
    });
    expect(Object.isFrozen(mode)).toBe(true);
    expect(mode.kind === "hosted" && Object.isFrozen(mode.google)).toBe(true);
    expect(GOOGLE_ENDPOINTS.authorize.startsWith("https://accounts.google.com/")).toBe(true);
    expect(GOOGLE_ENDPOINTS.token.startsWith("https://oauth2.googleapis.com/")).toBe(true);
    expect(GOOGLE_ENDPOINTS.userinfo.startsWith("https://openidconnect.googleapis.com/")).toBe(
      true,
    );
  });

  it("falls back to operator mode when Google is half configured or malformed", () => {
    for (const env of [
      { GOOGLE_CLIENT_ID: GOOGLE.GOOGLE_CLIENT_ID },
      {
        GOOGLE_CLIENT_ID: GOOGLE.GOOGLE_CLIENT_ID,
        GOOGLE_CLIENT_SECRET: GOOGLE.GOOGLE_CLIENT_SECRET,
      },
      { ...GOOGLE, GOOGLE_REDIRECT_URI: "http://demo.evorra.example/api/auth/google/callback" },
      { ...GOOGLE, GOOGLE_REDIRECT_URI: "https://demo.evorra.example/api/auth/google" },
      {
        ...GOOGLE,
        GOOGLE_REDIRECT_URI: "https://demo.evorra.example/api/auth/google/callback?x=1",
      },
      {
        ...GOOGLE,
        GOOGLE_REDIRECT_URI: "https://u:p@demo.evorra.example/api/auth/google/callback",
      },
      { ...GOOGLE, GOOGLE_CLIENT_SECRET: "has a space" },
      { ...GOOGLE, GOOGLE_CLIENT_ID: "", GOOGLE_CLIENT_SECRET: "" },
    ]) {
      expect(readAuthMode({ AUTH_PUBLIC_SIGNUP: "1", ...env }), JSON.stringify(env)).toEqual({
        kind: "operator",
      });
    }
  });

  it("points the three endpoints at a loopback override and nowhere else", () => {
    const mode = readAuthMode({
      AUTH_PUBLIC_SIGNUP: "1",
      ...GOOGLE,
      GOOGLE_OAUTH_ENDPOINT_OVERRIDE: "http://127.0.0.1:3399",
    });
    expect(mode.kind === "hosted" && mode.google?.endpoints).toEqual({
      authorize: "http://127.0.0.1:3399/o/oauth2/v2/auth",
      token: "http://127.0.0.1:3399/token",
      userinfo: "http://127.0.0.1:3399/v1/userinfo",
    });
    for (const override of [
      "https://127.0.0.1:3399",
      "http://evil.example",
      "http://127.0.0.1.evil.example",
      "http://127.0.0.1:3399/path",
      "http://127.0.0.1:3399/?q=1",
      "not a url",
    ]) {
      expect(
        readAuthMode({
          AUTH_PUBLIC_SIGNUP: "1",
          ...GOOGLE,
          GOOGLE_OAUTH_ENDPOINT_OVERRIDE: override,
        }),
        override,
      ).toEqual({ kind: "operator" });
    }
  });

  it("carries the allowlist deduplicated, and refuses one it cannot read", () => {
    const mode = readAuthMode({
      AUTH_PUBLIC_SIGNUP: "1",
      AUTH_SIGNUP_ALLOWED_DOMAINS: "bank.example, partner.example,bank.example",
    });
    expect(mode.kind === "hosted" && mode.allowedDomains).toEqual([
      "bank.example",
      "partner.example",
    ]);
    expect(mode.kind === "hosted" && Object.isFrozen(mode.allowedDomains)).toBe(true);
    for (const list of [
      "Bank.Example",
      "localhost",
      "bank.example,",
      ",",
      "a b.example",
      "-x.example",
    ]) {
      expect(
        readAuthMode({ AUTH_PUBLIC_SIGNUP: "1", AUTH_SIGNUP_ALLOWED_DOMAINS: list }),
        list,
      ).toEqual({ kind: "operator" });
    }
  });

  it("treats an empty hosted variable as unset, not as malformed", () => {
    // A `.env` copied from the template leaves blank lines; they must not flip the mode.
    expect(
      readAuthMode({
        AUTH_PUBLIC_SIGNUP: "1",
        GOOGLE_CLIENT_ID: "",
        GOOGLE_CLIENT_SECRET: "",
        GOOGLE_REDIRECT_URI: "",
        AUTH_SIGNUP_ALLOWED_DOMAINS: "",
        GOOGLE_OAUTH_ENDPOINT_OVERRIDE: "   ",
      }),
    ).toEqual({ kind: "hosted", google: undefined, allowedDomains: undefined });
  });

  it("is a function of the environment alone", () => {
    const env = { AUTH_PUBLIC_SIGNUP: "1", ...GOOGLE, AUTH_SIGNUP_ALLOWED_DOMAINS: "bank.example" };
    const first = JSON.stringify(readAuthMode(env));
    for (let n = 0; n < 10; n += 1) {
      expect(JSON.stringify(readAuthMode(env))).toBe(first);
    }
  });
});
