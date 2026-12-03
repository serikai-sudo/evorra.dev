import { describe, expect, it } from "vitest";

import {
  DELETE as callbackDelete,
  GET as callback,
  PATCH as callbackPatch,
  POST as callbackPost,
  PUT as callbackPut,
} from "./google/callback/route";
import { DELETE, GET as start, PATCH, POST, PUT } from "./google/route";

/**
 * The two Google routes in operator mode, which is the mode of a test process: `AUTH_PUBLIC_SIGNUP`
 * is not set here, so this is the bank's deployment. Both routes exist in the build whatever the
 * mode, and what is pinned is that in operator mode they do nothing but point at the sign-in page:
 * no cookie, no random, no request leaving the process.
 *
 * The hosted behaviour of the same handlers is driven end to end against a fake Google in
 * `playwright.hosted.config.ts`; the core they call is unit tested in `lib/google-oauth.test.ts`.
 */

const ORIGIN = "http://127.0.0.1:3000";

function startRequest(headers: Record<string, string> = {}): Request {
  return new Request(`${ORIGIN}/api/auth/google`, { method: "GET", headers });
}

function callbackRequest(
  query = "code=4%2Fabc&state=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
): Request {
  return new Request(`${ORIGIN}/api/auth/google/callback?${query}`, {
    method: "GET",
    headers: { cookie: "evorra_oauth=forged.cookie" },
  });
}

/** Counts every call to the global `fetch` while `run` runs; nothing may leave the process. */
async function countingFetch(run: () => Promise<void>): Promise<number> {
  const original = globalThis.fetch;
  let calls = 0;
  globalThis.fetch = (...args: Parameters<typeof fetch>) => {
    calls += 1;
    return original(...args);
  };
  try {
    await run();
  } finally {
    globalThis.fetch = original;
  }
  return calls;
}

describe("the Google start route in operator mode", () => {
  it("sends the caller to the sign-in page and sets no cookie", async () => {
    const response = start(startRequest());
    expect(response.status).toBe(303);
    expect(response.headers.get("location")).toBe("/signin");
    expect(response.headers.get("set-cookie")).toBeNull();
    expect(response.headers.get("cache-control")).toBe("no-store");
    expect(await response.text()).toBe("");
  });

  it("makes no request to anyone", async () => {
    expect(
      await countingFetch(async () => {
        start(startRequest());
        start(startRequest({ "x-forwarded-proto": "https" }));
        await callback(callbackRequest());
      }),
    ).toBe(0);
  });

  it("serves no method but GET", () => {
    for (const [name, handler] of [
      ["POST", POST],
      ["PUT", PUT],
      ["PATCH", PATCH],
      ["DELETE", DELETE],
    ] as const) {
      const response = handler();
      expect(response.status, name).toBe(405);
      expect(response.headers.get("allow"), name).toBe("GET");
    }
  });
});

describe("the Google callback route in operator mode", () => {
  it("sends the caller to the sign-in page whatever the query carries", async () => {
    for (const query of [
      "code=4%2Fabc&state=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
      "",
      "error=access_denied",
      "code=x&state=y&redirect=https://evil.example",
    ]) {
      const response = await callback(callbackRequest(query));
      expect(response.status, query).toBe(303);
      expect(response.headers.get("location"), query).toBe("/signin");
      expect(await response.text(), query).toBe("");
    }
  });

  it("never throws, and never answers 500", async () => {
    const hostile = new Request(`${ORIGIN}/api/auth/google/callback?code=%00&state=%ff`, {
      method: "GET",
      headers: { cookie: "evorra_oauth=" + "x".repeat(5000) },
    });
    const response = await callback(hostile);
    expect(response.status).toBe(303);
  });

  it("serves no method but GET", () => {
    for (const [name, handler] of [
      ["POST", callbackPost],
      ["PUT", callbackPut],
      ["PATCH", callbackPatch],
      ["DELETE", callbackDelete],
    ] as const) {
      const response = handler();
      expect(response.status, name).toBe(405);
      expect(response.headers.get("allow"), name).toBe("GET");
    }
  });

  it("names neither a variable, a step nor Google in what it answers", async () => {
    const responses = [start(startRequest()), await callback(callbackRequest())];
    for (const response of responses) {
      const serialised = `${await response.text()}${JSON.stringify([...response.headers])}`;
      for (const literal of [
        "GOOGLE",
        "AUTH_PUBLIC_SIGNUP",
        "DATABASE_URL",
        "state",
        "token",
        "client",
      ]) {
        expect(serialised, literal).not.toContain(literal);
      }
    }
  });
});
