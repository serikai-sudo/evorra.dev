import { describe, expect, it } from "vitest";

import {
  GOOGLE_CALLBACK_PATH,
  GOOGLE_ENV_KEYS,
  readGoogleConfig,
  readOAuthEndpointOverride,
  readSignupAllowedDomains,
} from "./env";

/**
 * The three readers hosted mode adds. Each is absent / invalid / present like the model's reader,
 * and each is checked for the one property that matters to it: Google all-or-nothing with a redirect
 * URI that is ours; an override that can only be loopback; an allowlist of names that an address
 * this console canonicalises could actually end in.
 */

const FULL = {
  GOOGLE_CLIENT_ID: "1234-abc.apps.googleusercontent.com",
  GOOGLE_CLIENT_SECRET: "GOCSPX-not-a-real-secret",
  GOOGLE_REDIRECT_URI: "https://demo.evorra.example/api/auth/google/callback",
};

describe("readGoogleConfig", () => {
  it("is absent when no variable is set, and when all three are blank", () => {
    expect(readGoogleConfig({})).toEqual({ kind: "absent" });
    expect(
      readGoogleConfig({
        GOOGLE_CLIENT_ID: "",
        GOOGLE_CLIENT_SECRET: " ",
        GOOGLE_REDIRECT_URI: "",
      }),
    ).toEqual({ kind: "absent" });
    expect([...GOOGLE_ENV_KEYS]).toEqual([
      "GOOGLE_CLIENT_ID",
      "GOOGLE_CLIENT_SECRET",
      "GOOGLE_REDIRECT_URI",
    ]);
  });

  it("is present with the three values renamed when all parse", () => {
    expect(readGoogleConfig(FULL)).toEqual({
      kind: "present",
      value: {
        clientId: FULL.GOOGLE_CLIENT_ID,
        clientSecret: FULL.GOOGLE_CLIENT_SECRET,
        redirectUri: FULL.GOOGLE_REDIRECT_URI,
      },
    });
  });

  it("is invalid when one of the three is missing: all or nothing", () => {
    for (const key of GOOGLE_ENV_KEYS) {
      const env = Object.fromEntries(Object.entries(FULL).filter(([name]) => name !== key));
      expect(readGoogleConfig(env), key).toEqual({ kind: "invalid" });
      expect(readGoogleConfig({ ...FULL, [key]: "" }), `${key} blank`).toEqual({ kind: "invalid" });
    }
  });

  it("accepts a redirect URI only on our callback path, https or loopback http", () => {
    for (const uri of [
      "https://demo.evorra.example/api/auth/google/callback",
      "https://demo.evorra.example:8443/api/auth/google/callback",
      "http://127.0.0.1:3000/api/auth/google/callback",
      "http://localhost:3000/api/auth/google/callback",
      "http://[::1]:3000/api/auth/google/callback",
    ]) {
      expect(readGoogleConfig({ ...FULL, GOOGLE_REDIRECT_URI: uri }).kind, uri).toBe("present");
    }
    for (const uri of [
      "http://demo.evorra.example/api/auth/google/callback",
      "http://127.0.0.1.evil.example/api/auth/google/callback",
      "https://demo.evorra.example/api/auth/google/callback/",
      "https://demo.evorra.example/api/auth/google",
      "https://demo.evorra.example/API/auth/google/callback",
      "https://demo.evorra.example/api/auth/google/callback?next=x",
      "https://demo.evorra.example/api/auth/google/callback#x",
      "https://user:pw@demo.evorra.example/api/auth/google/callback",
      "demo.evorra.example/api/auth/google/callback",
      "javascript:alert(1)",
      "",
    ]) {
      expect(readGoogleConfig({ ...FULL, GOOGLE_REDIRECT_URI: uri }).kind, uri).not.toBe("present");
    }
    expect(GOOGLE_CALLBACK_PATH).toBe("/api/auth/google/callback");
  });

  it("refuses a client id or secret with whitespace or non-ASCII, and bounds their length", () => {
    for (const [key, value] of [
      ["GOOGLE_CLIENT_ID", "has space"],
      ["GOOGLE_CLIENT_ID", "x".repeat(257)],
      ["GOOGLE_CLIENT_ID", "idé"],
      ["GOOGLE_CLIENT_SECRET", "x".repeat(1025)],
      ["GOOGLE_CLIENT_SECRET", "tab\there"],
      ["GOOGLE_CLIENT_SECRET", "new\nline"],
    ] as const) {
      expect(readGoogleConfig({ ...FULL, [key]: value }), `${key}=${value.slice(0, 8)}`).toEqual({
        kind: "invalid",
      });
    }
    expect(readGoogleConfig({ ...FULL, GOOGLE_CLIENT_SECRET: "x".repeat(1024) }).kind).toBe(
      "present",
    );
  });
});

describe("readOAuthEndpointOverride", () => {
  it("is absent when unset or blank", () => {
    expect(readOAuthEndpointOverride({})).toEqual({ kind: "absent" });
    expect(readOAuthEndpointOverride({ GOOGLE_OAUTH_ENDPOINT_OVERRIDE: "" })).toEqual({
      kind: "absent",
    });
  });

  it("accepts only a bare http origin on loopback, and returns the origin", () => {
    for (const [value, origin] of [
      ["http://127.0.0.1:3399", "http://127.0.0.1:3399"],
      ["http://127.0.0.1:3399/", "http://127.0.0.1:3399"],
      ["http://localhost:8080", "http://localhost:8080"],
      ["http://[::1]:3399", "http://[::1]:3399"],
    ] as const) {
      expect(readOAuthEndpointOverride({ GOOGLE_OAUTH_ENDPOINT_OVERRIDE: value }), value).toEqual({
        kind: "present",
        value: origin,
      });
    }
    for (const value of [
      "https://127.0.0.1:3399",
      "http://accounts.google.com",
      "http://127.0.0.1.evil.example:3399",
      "http://127.0.0.1:3399/fake",
      "http://127.0.0.1:3399/?x=1",
      "http://127.0.0.1:3399/#x",
      "http://u:p@127.0.0.1:3399",
      "127.0.0.1:3399",
      `http://127.0.0.1:3399/${"x".repeat(2048)}`,
    ]) {
      expect(readOAuthEndpointOverride({ GOOGLE_OAUTH_ENDPOINT_OVERRIDE: value }), value).toEqual({
        kind: "invalid",
      });
    }
  });
});

describe("readSignupAllowedDomains", () => {
  it("is absent when unset or blank", () => {
    expect(readSignupAllowedDomains({})).toEqual({ kind: "absent" });
    expect(readSignupAllowedDomains({ AUTH_SIGNUP_ALLOWED_DOMAINS: "  " })).toEqual({
      kind: "absent",
    });
  });

  it("splits on commas, trims, deduplicates and freezes", () => {
    const read = readSignupAllowedDomains({
      AUTH_SIGNUP_ALLOWED_DOMAINS: " bank.example ,partner.co.uk, bank.example",
    });
    expect(read).toEqual({ kind: "present", value: ["bank.example", "partner.co.uk"] });
    expect(read.kind === "present" && Object.isFrozen(read.value)).toBe(true);
  });

  it("refuses anything an address this console canonicalises could not end in", () => {
    for (const value of [
      "Bank.Example",
      "localhost",
      "bank",
      "bank.example,",
      ",bank.example",
      "bank..example",
      "-bank.example",
      "bank-.example",
      "bank.example/path",
      "@bank.example",
      "bank.example partner.example",
      `${"a".repeat(64)}.example`,
      Array.from({ length: 33 }, (_, n) => `d${String(n)}.example`).join(","),
      "x".repeat(4097),
    ]) {
      expect(
        readSignupAllowedDomains({ AUTH_SIGNUP_ALLOWED_DOMAINS: value }),
        value.slice(0, 32),
      ).toEqual({ kind: "invalid" });
    }
    expect(
      readSignupAllowedDomains({
        AUTH_SIGNUP_ALLOWED_DOMAINS: Array.from(
          { length: 32 },
          (_, n) => `d${String(n)}.example`,
        ).join(","),
      }).kind,
    ).toBe("present");
  });
});
