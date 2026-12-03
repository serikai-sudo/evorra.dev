import { createIdentityKeyPairFromKeys, type IdentityVerifier } from "@mcpshield/identity";
import { createHash, generateKeyPairSync } from "node:crypto";
import { describe, expect, it } from "vitest";

import type { GoogleOAuthConfig } from "./auth-mode";
import {
  beginAuthorization,
  callerKeyOf,
  clearCookieHeader,
  completeAuthorization,
  forwardedHttps,
  OAUTH_COOKIE,
  OAUTH_COOKIE_PATH,
  OAUTH_WINDOW_MS,
  openTransient,
  readCookie,
  sealTransient,
  setCookieHeader,
  TRANSIENT_DOMAIN,
  type GoogleOAuthDeps,
} from "./google-oauth";

/**
 * The Google round trip with every port faked: a real Ed25519 pair for the transient envelope, a
 * recording `fetch`, a fixed clock and a fixed random source. What is pinned: the authorization
 * URL carries PKCE and no secret; the transient cookie is signed and bound to this deployment's
 * key; nothing is fetched before the `state` matches; the exchange sends the verifier and the
 * secret to the token endpoint and nowhere else; only a verified address becomes a subject; and
 * no failure carries a token, a code, a secret or an address.
 */

function keyPair(): {
  readonly signer: GoogleOAuthDeps["signer"];
  readonly verifier: IdentityVerifier;
} {
  const pem = generateKeyPairSync("ed25519").privateKey.export({ type: "pkcs8", format: "pem" });
  const keys = createIdentityKeyPairFromKeys({ privateKey: pem.toString() });
  if (!keys.ok) {
    throw new Error(keys.code);
  }
  return { signer: keys.signer, verifier: keys.verifier };
}

const KEYS = keyPair();
const OTHER_KEYS = keyPair();
const NOW = 1_764_720_000_000;

const CONFIG: GoogleOAuthConfig = {
  clientId: "1234-abc.apps.googleusercontent.com",
  clientSecret: "GOCSPX-this-must-never-leak",
  redirectUri: "https://demo.evorra.example/api/auth/google/callback",
  endpoints: {
    authorize: "https://accounts.fake.example/o/oauth2/v2/auth",
    token: "https://oauth2.fake.example/token",
    userinfo: "https://openidconnect.fake.example/v1/userinfo",
  },
};

/** Deterministic bytes: the n-th call fills with n+1, so two calls never produce the same value. */
function randomSource(): (bytes: number) => Uint8Array {
  let call = 0;
  return (bytes) => {
    call += 1;
    return new Uint8Array(bytes).fill(call);
  };
}

type Call = { readonly url: string; readonly init: RequestInit };

type Step = Response | (() => Response) | "throw";

type FetchScript = {
  readonly token?: Step | undefined;
  readonly userinfo?: Step | undefined;
};

function json(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json" },
  });
}

function recordingFetch(script: FetchScript): {
  readonly fetch: GoogleOAuthDeps["fetch"];
  readonly calls: Call[];
} {
  const calls: Call[] = [];
  const fetch: GoogleOAuthDeps["fetch"] = (url, init) => {
    calls.push({ url, init });
    const step = url === CONFIG.endpoints.token ? script.token : script.userinfo;
    if (step === "throw") {
      return Promise.reject(new Error("network down"));
    }
    if (step === undefined) {
      return Promise.resolve(new Response(null, { status: 404 }));
    }
    return Promise.resolve(typeof step === "function" ? step() : step);
  };
  return { fetch, calls };
}

const HAPPY: FetchScript = {
  token: () => json({ access_token: "ya29.access-token-value", token_type: "Bearer" }),
  userinfo: () => json({ sub: "g-1", email: "Person@Example.com", email_verified: true }),
};

function depsWith(
  script: FetchScript,
  now = NOW,
): { readonly deps: GoogleOAuthDeps; readonly calls: Call[] } {
  const recording = recordingFetch(script);
  return {
    deps: {
      config: CONFIG,
      signer: KEYS.signer,
      verifier: KEYS.verifier,
      fetch: recording.fetch,
      now: () => now,
      random: randomSource(),
    },
    calls: recording.calls,
  };
}

/** A begun flow: the cookie the browser would hold and the state Google would echo. */
function begun(): {
  readonly cookie: string;
  readonly state: string;
  readonly verifier: string;
  readonly location: URL;
} {
  const result = beginAuthorization({
    config: CONFIG,
    signer: KEYS.signer,
    now: () => NOW,
    random: randomSource(),
  });
  if (!result.ok) {
    throw new Error("begin failed");
  }
  const opened = openTransient(result.cookie, KEYS.verifier, NOW);
  if (!opened.ok) {
    throw new Error("cookie did not open");
  }
  return {
    cookie: result.cookie,
    state: opened.transient.state,
    verifier: opened.transient.verifier,
    location: new URL(result.location),
  };
}

describe("beginning the flow", () => {
  it("builds the authorization URL with PKCE and without the secret", () => {
    const { location, state, verifier } = begun();
    expect(location.origin + location.pathname).toBe(CONFIG.endpoints.authorize);
    const params = location.searchParams;
    expect(params.get("client_id")).toBe(CONFIG.clientId);
    expect(params.get("redirect_uri")).toBe(CONFIG.redirectUri);
    expect(params.get("response_type")).toBe("code");
    expect(params.get("scope")).toBe("openid email");
    expect(params.get("code_challenge_method")).toBe("S256");
    expect(params.get("state")).toBe(state);
    expect(state).toMatch(/^[A-Za-z0-9_-]{43}$/u);
    expect(verifier).toMatch(/^[A-Za-z0-9_-]{43}$/u);
    expect(state).not.toBe(verifier);
    // The challenge is the hash of the verifier the cookie holds, and the verifier itself is not in the URL.
    const challenge = createHash("sha256").update(verifier, "ascii").digest("base64url");
    expect(params.get("code_challenge")).toBe(challenge);
    expect(location.toString()).not.toContain(verifier);
    expect(location.toString()).not.toContain(CONFIG.clientSecret);
    expect([...params.keys()].sort()).toEqual([
      "client_id",
      "code_challenge",
      "code_challenge_method",
      "redirect_uri",
      "response_type",
      "scope",
      "state",
    ]);
  });

  it("seals the state and the verifier for ten minutes under the operator key", () => {
    const { cookie } = begun();
    const opened = openTransient(cookie, KEYS.verifier, NOW);
    expect(opened.ok && opened.transient.exp).toBe(NOW + OAUTH_WINDOW_MS);
    expect(OAUTH_WINDOW_MS).toBe(600_000);
    expect(cookie).toMatch(/^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/u);
    expect(cookie.length).toBeLessThan(400);
  });

  it("produces a different state for every flow and the same for the same randomness", () => {
    const a = begun();
    const b = begun();
    expect(a.state).toBe(b.state);
    const random = randomSource();
    const first = beginAuthorization({
      config: CONFIG,
      signer: KEYS.signer,
      now: () => NOW,
      random,
    });
    const second = beginAuthorization({
      config: CONFIG,
      signer: KEYS.signer,
      now: () => NOW,
      random,
    });
    expect(first.ok && second.ok && first.location !== second.location).toBe(true);
  });

  it("refuses to begin on a random source that returns the wrong amount", () => {
    expect(
      beginAuthorization({
        config: CONFIG,
        signer: KEYS.signer,
        now: () => NOW,
        random: () => new Uint8Array(4),
      }),
    ).toEqual({ ok: false });
  });
});

describe("the transient envelope", () => {
  const PAYLOAD = { state: "a".repeat(43), verifier: "b".repeat(43), exp: NOW + 1 };

  it("round trips and is frozen to its own payload", () => {
    const cookie = sealTransient(PAYLOAD, KEYS.signer);
    expect(openTransient(cookie, KEYS.verifier, NOW)).toEqual({ ok: true, transient: PAYLOAD });
    expect(TRANSIENT_DOMAIN).toBe("evorra-control-plane/oauth-transient-v1\n");
  });

  it("does not open once expired, nor under another deployment's key", () => {
    const cookie = sealTransient(PAYLOAD, KEYS.signer);
    expect(openTransient(cookie, KEYS.verifier, NOW + 1)).toEqual({ ok: false });
    expect(openTransient(cookie, KEYS.verifier, NOW + 100_000)).toEqual({ ok: false });
    expect(openTransient(cookie, OTHER_KEYS.verifier, NOW)).toEqual({ ok: false });
  });

  it("does not open when a byte of the body or the signature changes", () => {
    const cookie = sealTransient(PAYLOAD, KEYS.signer);
    const [body, signature] = cookie.split(".") as [string, string];
    const flip = (text: string, at: number): string =>
      `${text.slice(0, at)}${text[at] === "A" ? "B" : "A"}${text.slice(at + 1)}`;
    for (const tampered of [
      `${flip(body, 5)}.${signature}`,
      `${body}.${flip(signature, 5)}`,
      `${body}.${signature.slice(0, -1)}`,
      `${body}x.${signature}`,
    ]) {
      expect(openTransient(tampered, KEYS.verifier, NOW), tampered.slice(0, 12)).toEqual({
        ok: false,
      });
    }
  });

  it("does not open a body this deployment never signed, even with a valid-looking shape", () => {
    // Signed over the raw body without the domain prefix: another protocol's signature.
    const body = Buffer.from(JSON.stringify(PAYLOAD), "utf8").toString("base64url");
    const bare = Buffer.from(KEYS.signer.sign(Buffer.from(body, "utf8"))).toString("base64url");
    expect(openTransient(`${body}.${bare}`, KEYS.verifier, NOW)).toEqual({ ok: false });
  });

  it("refuses every malformed cookie without throwing", () => {
    for (const cookie of [
      undefined,
      null,
      42,
      "",
      "no-dot",
      "a.b.c",
      "not+base64url.aaaa",
      `${"a".repeat(1100)}.bbbb`,
      "YQ.YQ",
      `${Buffer.from("{}", "utf8").toString("base64url")}.${"A".repeat(86)}`,
    ]) {
      expect(openTransient(cookie, KEYS.verifier, NOW), String(cookie).slice(0, 16)).toEqual({
        ok: false,
      });
    }
  });

  it("refuses a payload that is not canonical or carries extra keys, even when signed by us", () => {
    for (const text of [
      JSON.stringify({ verifier: PAYLOAD.verifier, state: PAYLOAD.state, exp: PAYLOAD.exp }), // key order
      JSON.stringify({ ...PAYLOAD, extra: 1 }),
      JSON.stringify({ state: PAYLOAD.state, exp: PAYLOAD.exp }),
      JSON.stringify({ ...PAYLOAD, exp: "soon" }),
      JSON.stringify({ ...PAYLOAD, state: "short" }),
      "[]",
    ]) {
      const body = Buffer.from(text, "utf8").toString("base64url");
      const signature = Buffer.from(
        KEYS.signer.sign(Buffer.from(`${TRANSIENT_DOMAIN}${body}`, "utf8")),
      ).toString("base64url");
      expect(openTransient(`${body}.${signature}`, KEYS.verifier, NOW), text).toEqual({
        ok: false,
      });
    }
  });

  it("accepts only the literal true from the verifier, and does not crash on a rejected promise", async () => {
    const cookie = sealTransient(PAYLOAD, KEYS.signer);
    for (const [label, answer] of [
      ["one", 1],
      ["string true", "true"],
      ["object", {}],
      ["array", []],
      ["resolved promise", Promise.resolve(true)],
      ["function", () => true],
      ["null", null],
      ["undefined", undefined],
    ] as const) {
      const lying: IdentityVerifier = { ...KEYS.verifier, verify: () => answer as never };
      expect(openTransient(cookie, lying, NOW), label).toEqual({ ok: false });
    }
    const throwing: IdentityVerifier = {
      ...KEYS.verifier,
      verify: () => {
        throw new Error("hsm down");
      },
    };
    expect(openTransient(cookie, throwing, NOW)).toEqual({ ok: false });

    const unhandled: unknown[] = [];
    const onUnhandled = (reason: unknown): void => {
      unhandled.push(reason);
    };
    process.on("unhandledRejection", onUnhandled);
    try {
      const rejecting: IdentityVerifier = {
        ...KEYS.verifier,
        verify: () => Promise.reject(new Error("hsm down")) as never,
      };
      expect(openTransient(cookie, rejecting, NOW)).toEqual({ ok: false });
      // A rejection nobody observes, to prove this test can see one at all.
      const control = new Error("control: nobody observes this one");
      void Promise.reject(control);
      await new Promise((resolve) => {
        setImmediate(resolve);
      });
      expect(unhandled).toEqual([control]);
    } finally {
      process.off("unhandledRejection", onUnhandled);
    }
  });
});

describe("completing the flow", () => {
  it("exchanges the code with the verifier and the secret, reads the address and canonicalises it", async () => {
    const { cookie, state, verifier } = begun();
    const { deps, calls } = depsWith(HAPPY);
    const result = await completeAuthorization(deps, { code: "4/0AbCdEf-ghIJ", state, cookie });
    expect(result).toEqual({ ok: true, sub: "person@example.com" });
    expect(Object.isFrozen(result)).toBe(true);

    expect(calls.map((call) => call.url)).toEqual([
      CONFIG.endpoints.token,
      CONFIG.endpoints.userinfo,
    ]);
    const exchange = calls[0] as Call;
    expect(exchange.init.method).toBe("POST");
    expect(exchange.init.redirect).toBe("error");
    expect(exchange.init.signal).toBeInstanceOf(AbortSignal);
    const form = new URLSearchParams(
      typeof exchange.init.body === "string" ? exchange.init.body : "",
    );
    expect(Object.fromEntries(form)).toEqual({
      code: "4/0AbCdEf-ghIJ",
      client_id: CONFIG.clientId,
      client_secret: CONFIG.clientSecret,
      redirect_uri: CONFIG.redirectUri,
      grant_type: "authorization_code",
      code_verifier: verifier,
    });
    const info = calls[1] as Call;
    expect(info.init.method).toBe("GET");
    expect(new Headers(info.init.headers).get("authorization")).toBe(
      "Bearer ya29.access-token-value",
    );
    // The secret goes to the token endpoint and to nobody else.
    expect(JSON.stringify(info.init)).not.toContain(CONFIG.clientSecret);
  });

  it("fetches nothing without a cookie, with a bad cookie, or with a state that does not match", async () => {
    const { cookie, state } = begun();
    const cases: readonly [Parameters<typeof completeAuthorization>[1], string][] = [
      [{ code: "4/abc", state, cookie: undefined }, "no_transient"],
      [{ code: "4/abc", state, cookie: "forged.cookie" }, "bad_transient"],
      [
        {
          code: "4/abc",
          state,
          cookie: sealTransient({ state, verifier: "b".repeat(43), exp: NOW - 1 }, KEYS.signer),
        },
        "bad_transient",
      ],
      [
        {
          code: "4/abc",
          state,
          cookie: sealTransient(
            { state, verifier: "b".repeat(43), exp: NOW + 1 },
            OTHER_KEYS.signer,
          ),
        },
        "bad_transient",
      ],
      [{ code: "4/abc", state: "c".repeat(43), cookie }, "state_mismatch"],
      [
        { code: "4/abc", state: `${state.slice(0, -1)}${state.endsWith("A") ? "B" : "A"}`, cookie },
        "state_mismatch",
      ],
      [{ code: "4/abc", state: undefined, cookie }, "state_mismatch"],
      [{ code: "4/abc", state: ["x"], cookie }, "state_mismatch"],
      [{ code: "4/abc", state: "", cookie }, "state_mismatch"],
    ];
    for (const [input, code] of cases) {
      const { deps, calls } = depsWith(HAPPY);
      expect(await completeAuthorization(deps, input), code).toEqual({ ok: false, code });
      expect(calls, code).toEqual([]);
    }
  });

  it("fetches nothing for a code it would not put in a request", async () => {
    const { cookie, state } = begun();
    for (const code of [undefined, "", "x".repeat(2049), "has space", "non-ascii-é", 42, null]) {
      const { deps, calls } = depsWith(HAPPY);
      expect(
        await completeAuthorization(deps, { code, state, cookie }),
        String(code).slice(0, 12),
      ).toEqual({
        ok: false,
        code: "invalid_code",
      });
      expect(calls).toEqual([]);
    }
  });

  it("fails closed on every way the exchange can go wrong, and never asks for the address then", async () => {
    const { cookie, state } = begun();
    for (const [label, token] of [
      ["401", json({ error: "invalid_grant" }, 401)],
      ["500", new Response("boom", { status: 500 })],
      ["302", new Response(null, { status: 302, headers: { location: "https://evil.example" } })],
      ["not json", new Response("<html>", { status: 200 })],
      ["no token", json({ token_type: "Bearer" })],
      ["empty token", json({ access_token: "" })],
      ["huge token", json({ access_token: "x".repeat(5000) })],
      ["huge body", new Response(`{"access_token":"${"x".repeat(70_000)}"}`, { status: 200 })],
      ["empty body", new Response(null, { status: 200 })],
      ["throws", "throw"],
    ] as const) {
      const { deps, calls } = depsWith({ token, userinfo: HAPPY.userinfo });
      expect(await completeAuthorization(deps, { code: "4/abc", state, cookie }), label).toEqual({
        ok: false,
        code: "exchange_failed",
      });
      expect(
        calls.map((call) => call.url),
        label,
      ).toEqual([CONFIG.endpoints.token]);
    }
  });

  it("believes only a verified, canonicalisable address", async () => {
    const { cookie, state } = begun();
    for (const [label, userinfo, code] of [
      ["401", json({}, 401), "userinfo_failed"],
      ["not json", new Response("nope", { status: 200 }), "userinfo_failed"],
      ["no email", json({ sub: "g-1", email_verified: true }), "userinfo_failed"],
      ["throws", "throw", "userinfo_failed"],
      ["unverified", json({ email: "p@example.com", email_verified: false }), "email_unverified"],
      ["string true", json({ email: "p@example.com", email_verified: "true" }), "email_unverified"],
      ["missing flag", json({ email: "p@example.com" }), "email_unverified"],
      ["no at sign", json({ email: "nobody", email_verified: true }), "email_not_canonical"],
      [
        "two at signs",
        json({ email: "a@@b.example", email_verified: true }),
        "email_not_canonical",
      ],
      ["bidi", json({ email: "a‮@b.example", email_verified: true }), "email_not_canonical"],
    ] as const) {
      const { deps } = depsWith({ token: HAPPY.token, userinfo });
      expect(await completeAuthorization(deps, { code: "4/abc", state, cookie }), label).toEqual({
        ok: false,
        code,
      });
    }
  });

  it("carries no code, token, secret, verifier or address in any failure", async () => {
    const { cookie, state, verifier } = begun();
    const failures = [
      await completeAuthorization(depsWith({ token: json({ error: "x" }, 400) }).deps, {
        code: "4/the-code",
        state,
        cookie,
      }),
      await completeAuthorization(
        depsWith({
          token: HAPPY.token,
          userinfo: json({ email: "secret.person@example.com", email_verified: false }),
        }).deps,
        { code: "4/the-code", state, cookie },
      ),
      await completeAuthorization(depsWith(HAPPY).deps, {
        code: "4/the-code",
        state: "z".repeat(43),
        cookie,
      }),
    ];
    const serialised = JSON.stringify(failures);
    for (const literal of [
      "the-code",
      "ya29",
      CONFIG.clientSecret,
      verifier,
      "secret.person",
      "example.com",
    ]) {
      expect(serialised, literal).not.toContain(literal);
    }
  });
});

describe("cookie plumbing", () => {
  it("writes the attributes the actions set through next/headers", () => {
    expect(
      setCookieHeader("evorra_session", "tok", {
        path: "/",
        maxAgeSeconds: 900,
        sameSite: "Strict",
        secure: true,
      }),
    ).toBe("evorra_session=tok; Path=/; Max-Age=900; HttpOnly; SameSite=Strict; Secure");
    expect(
      setCookieHeader(OAUTH_COOKIE, "c", {
        path: OAUTH_COOKIE_PATH,
        maxAgeSeconds: 600,
        sameSite: "Lax",
        secure: false,
      }),
    ).toBe("evorra_oauth=c; Path=/api/auth/google; Max-Age=600; HttpOnly; SameSite=Lax");
    expect(clearCookieHeader(OAUTH_COOKIE, OAUTH_COOKIE_PATH, true)).toBe(
      "evorra_oauth=; Path=/api/auth/google; Max-Age=0; HttpOnly; SameSite=Lax; Secure",
    );
  });

  it("reads one cookie by its exact name, first occurrence first", () => {
    expect(readCookie("a=1; evorra_oauth=x.y; evorra_oauth=z", OAUTH_COOKIE)).toBe("x.y");
    expect(readCookie("evorra_oauth2=nope; other=1", OAUTH_COOKIE)).toBeUndefined();
    expect(readCookie("evorra_oauth", OAUTH_COOKIE)).toBeUndefined();
    expect(readCookie("=evorra_oauth", OAUTH_COOKIE)).toBeUndefined();
    expect(readCookie(null, OAUTH_COOKIE)).toBeUndefined();
    expect(readCookie("", OAUTH_COOKIE)).toBeUndefined();
  });

  it("marks Secure only behind a proxy that says https, and keys the limiter like the actions", () => {
    expect(
      forwardedHttps(
        new Request("http://127.0.0.1/", { headers: { "x-forwarded-proto": "https" } }),
      ),
    ).toBe(true);
    expect(
      forwardedHttps(
        new Request("http://127.0.0.1/", { headers: { "x-forwarded-proto": "http" } }),
      ),
    ).toBe(false);
    expect(forwardedHttps(new Request("http://127.0.0.1/"))).toBe(false);
    expect(
      callerKeyOf(
        new Request("http://127.0.0.1/", { headers: { "x-forwarded-for": "10.0.0.9, 10.0.0.1" } }),
      ),
    ).toBe("10.0.0.9");
    expect(callerKeyOf(new Request("http://127.0.0.1/"))).toBe("local");
  });
});
