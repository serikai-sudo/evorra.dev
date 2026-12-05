import { generateKeyPairSync } from "node:crypto";

import {
  createIdentityKeyPairFromKeys,
  createIdentityPrincipalResolver,
  IdentityError,
  signToken,
  type IdentitySigner,
  type IdentityVerifier,
  type PrincipalResolver as IdentityResolver,
} from "@mcpshield/identity";
import { describe, expect, it } from "vitest";

import { createIdentityPrincipalResolverAdapter, type RequestProvenance } from "./identity-adapter";

/**
 * The adapter is the only place the factory's context meets identity's two cells, so these tests
 * run the real resolver over a real Ed25519 pair: a fake identity would prove the wiring and
 * nothing about the refusals the wiring exists for.
 */

const AUDIENCE = "evorra-control-plane";
const ISSUER = "bank-idp";
const SUB = "credit-bot";
/** 10:00 UTC — inside the sample policy's 9..18 window, and fixed so the test does not drift. */
const FIXED_NOW = Date.UTC(2026, 10, 28, 10, 0, 0);
const CONTEXT: RequestProvenance = { branch: "astana-hq", dataClass: "pii" };

type KeyPair = { readonly signer: IdentitySigner; readonly verifier: IdentityVerifier };

function keyPair(): KeyPair {
  const { privateKey } = generateKeyPairSync("ed25519");
  const result = createIdentityKeyPairFromKeys({
    privateKey: privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
  });
  if (!result.ok) {
    throw new Error(result.code);
  }
  return { signer: result.signer, verifier: result.verifier };
}

function tokenOf(signer: IdentitySigner, overrides: Record<string, unknown> = {}): string {
  const result = signToken(
    {
      iss: ISSUER,
      sub: SUB,
      aud: AUDIENCE,
      iat: FIXED_NOW - 1_000,
      exp: FIXED_NOW + 60_000,
      scopes: [],
      onBehalfOf: { userId: "u-aigerim", roles: ["credit_officer"], branch: "astana-hq" },
      delegationDepth: 0,
      agentLabels: ["credit_officer"],
      jti: "jti-1",
      ...overrides,
    },
    signer,
  );
  if (!result.ok) {
    throw new Error(result.code);
  }
  return result.token;
}

function liveIdentity(verifier: IdentityVerifier): IdentityResolver {
  return createIdentityPrincipalResolver({
    verifier,
    expectedAudience: AUDIENCE,
    trustedIssuers: [ISSUER],
    now: () => FIXED_NOW,
  });
}

/** An identity port that records what the adapter handed it, to inspect the two cells. */
function recordingIdentity(): {
  readonly identity: IdentityResolver;
  readonly handed: unknown[];
} {
  const handed: unknown[] = [];
  return {
    handed,
    identity: {
      resolve: (input) => {
        handed.push(input.transportContext);
        return Promise.resolve({
          agent: { id: SUB, labels: ["credit_officer"] },
          requestContext: { branch: CONTEXT.branch, hour: 10, dataClass: CONTEXT.dataClass },
        });
      },
    },
  };
}

describe("identity principal resolver adapter", () => {
  it("resolves a real token into the principal the factory validates", async () => {
    const keys = keyPair();
    const adapter = createIdentityPrincipalResolverAdapter({
      identity: liveIdentity(keys.verifier),
      extractToken: () => tokenOf(keys.signer),
      extractContext: () => CONTEXT,
    });

    await expect(
      adapter.resolve({ transportContext: {}, signal: new AbortController().signal }),
    ).resolves.toEqual({
      agent: { id: SUB, labels: ["credit_officer"] },
      user: { id: "u-aigerim", roles: ["credit_officer"], branch: "astana-hq" },
      // `hour` comes from identity's own clock, never from the transport.
      requestContext: { branch: "astana-hq", hour: 10, dataClass: "pii" },
    });
  });

  it("refuses a request with no token and one with no trusted context, the same way", async () => {
    const keys = keyPair();
    const identity = liveIdentity(keys.verifier);
    const cases = [
      {
        extractToken: (): undefined => undefined,
        extractContext: (): RequestProvenance => CONTEXT,
      },
      {
        extractToken: (): string => tokenOf(keys.signer),
        extractContext: (): undefined => undefined,
      },
    ];
    for (const [index, readers] of cases.entries()) {
      const adapter = createIdentityPrincipalResolverAdapter({ identity, ...readers });
      await expect(
        adapter.resolve({ transportContext: {}, signal: new AbortController().signal }),
        String(index),
      ).rejects.toMatchObject({ code: "invalid_transport_context" });
    }
  });

  it("does not decide the identity itself: another audience and another key are identity's refusals", async () => {
    const keys = keyPair();
    const foreign = keyPair();
    const identity = liveIdentity(keys.verifier);
    const readers = { extractContext: (): RequestProvenance => CONTEXT };

    const wrongAudience = createIdentityPrincipalResolverAdapter({
      identity,
      extractToken: () => tokenOf(keys.signer, { aud: "evorra-staging" }),
      ...readers,
    });
    await expect(
      wrongAudience.resolve({ transportContext: {}, signal: new AbortController().signal }),
    ).rejects.toMatchObject({ code: "audience_mismatch" });

    const wrongKey = createIdentityPrincipalResolverAdapter({
      identity,
      extractToken: () => tokenOf(foreign.signer),
      ...readers,
    });
    await expect(
      wrongKey.resolve({ transportContext: {}, signal: new AbortController().signal }),
    ).rejects.toMatchObject({ code: "bad_signature" });

    const expired = createIdentityPrincipalResolverAdapter({
      identity,
      extractToken: () =>
        tokenOf(keys.signer, { iat: FIXED_NOW - 120_000, exp: FIXED_NOW - 60_000 }),
      ...readers,
    });
    await expect(
      expired.resolve({ transportContext: {}, signal: new AbortController().signal }),
    ).rejects.toMatchObject({ code: "expired" });
  });

  it("treats a reader that throws as no identification", async () => {
    const keys = keyPair();
    const identity = liveIdentity(keys.verifier);
    const throwing = (): never => {
      throw new Error("header parsing blew up");
    };
    for (const readers of [
      { extractToken: throwing, extractContext: (): RequestProvenance => CONTEXT },
      { extractToken: (): string => tokenOf(keys.signer), extractContext: throwing },
    ]) {
      const adapter = createIdentityPrincipalResolverAdapter({ identity, ...readers });
      const refusal: unknown = await adapter
        .resolve({ transportContext: {}, signal: new AbortController().signal })
        .catch((error: unknown) => error);
      expect(refusal).toBeInstanceOf(IdentityError);
      expect(refusal).toMatchObject({ code: "resolver_error" });
      // The reader's own message never travels with the refusal.
      expect(JSON.stringify(refusal)).not.toContain("blew up");
    }
  });

  it("hands identity exactly two own data properties, and the caller's signal", async () => {
    const { identity, handed } = recordingIdentity();
    const controller = new AbortController();
    let seenSignal: AbortSignal | undefined;
    const adapter = createIdentityPrincipalResolverAdapter({
      identity: {
        resolve: (input) => {
          seenSignal = input.signal;
          return identity.resolve(input);
        },
      },
      extractToken: () => "token-value",
      extractContext: () => CONTEXT,
    });

    await adapter.resolve({ transportContext: { mcpReq: {} }, signal: controller.signal });
    const built = handed[0];
    expect(seenSignal).toBe(controller.signal);
    expect(typeof built === "object" && built !== null).toBe(true);
    const holder = built as object;
    expect(Object.keys(holder)).toEqual(["token", "requestContext"]);
    for (const key of ["token", "requestContext"]) {
      const descriptor = Object.getOwnPropertyDescriptor(holder, key);
      expect(descriptor?.enumerable, key).toBe(true);
      expect(descriptor !== undefined && "value" in descriptor, key).toBe(true);
      expect(typeof descriptor?.get, key).toBe("undefined");
    }
    // Nothing of the factory's own context travels on: identity would refuse an unknown key.
    expect(Object.hasOwn(holder, "mcpReq")).toBe(false);
  });

  it("offers the factory nothing but the port", () => {
    const adapter = createIdentityPrincipalResolverAdapter({
      identity: recordingIdentity().identity,
      extractToken: () => "t",
      extractContext: () => CONTEXT,
    });
    expect(Object.keys(adapter)).toEqual(["resolve"]);
    expect(Object.isFrozen(adapter)).toBe(true);
  });
});
