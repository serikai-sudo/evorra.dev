import { describe, expect, it } from "vitest";

import { createIdentityPrincipalResolver, RESOLVER_DEFAULTS, RESOLVER_LIMITS } from "./resolver";
import { signToken } from "./token";
import {
  abortedSignal,
  ALMATY_OFFSET_MINUTES,
  AUDIENCE,
  claimsOf,
  FIXED_NOW,
  ISSUER,
  OPEN_SIGNAL,
  OTHER_AUDIENCE,
  TEST_SIGNER,
  TEST_VERIFIER,
  tokenOf,
  transportOf,
  transportWith,
} from "./test-support";
import { IdentityError, type PrincipalResolver, type ResolvedPrincipal } from "./types";

function resolverOf(overrides: Record<string, unknown> = {}): PrincipalResolver {
  return createIdentityPrincipalResolver({
    verifier: TEST_VERIFIER,
    expectedAudience: AUDIENCE,
    trustedIssuers: [ISSUER],
    now: () => FIXED_NOW,
    ...overrides,
  });
}

async function outcomeOf(
  transportContext: unknown,
  overrides: Record<string, unknown> = {},
  signal: AbortSignal = OPEN_SIGNAL,
): Promise<string> {
  try {
    await resolverOf(overrides).resolve({ transportContext, signal });
    return "resolved";
  } catch (error) {
    if (error instanceof IdentityError) {
      expect(error.message).toBe(`identity_denied: ${error.code}`);
      return error.code;
    }
    throw error;
  }
}

async function principalOf(
  transportContext: unknown,
  overrides: Record<string, unknown> = {},
): Promise<ResolvedPrincipal> {
  return resolverOf(overrides).resolve({ transportContext, signal: OPEN_SIGNAL });
}

/** The field a bad configuration names, with the message/field invariant asserted. */
function configFieldOf(config: unknown): string {
  try {
    createIdentityPrincipalResolver(config);
  } catch (error) {
    if (error instanceof IdentityError) {
      expect(error.code).toBe("invalid_config");
      expect(error.message).toBe("identity_denied: invalid_config");
      return error.field ?? "(none)";
    }
    throw error;
  }
  throw new Error("expected IdentityError");
}

describe("createIdentityPrincipalResolver: the principal the PDP judges", () => {
  it("turns a legitimate token and trusted transport state into a principal", async () => {
    const principal = await principalOf(transportOf(tokenOf()), {
      hourOffsetMinutes: ALMATY_OFFSET_MINUTES,
    });
    expect(principal).toEqual({
      agent: { id: "agent-credit-1", labels: ["credit_officer"] },
      user: { id: "u-42", roles: ["credit_officer"], branch: "almaty" },
      // 04:30Z at UTC+5 is 09:30, inside a 9..18 window.
      requestContext: { branch: "almaty", hour: 9, dataClass: "pii" },
    });
    // An agent acting for nobody resolves without a user.
    const alone = await principalOf(transportOf(tokenOf({ onBehalfOf: undefined })));
    expect("user" in alone).toBe(false);
    expect(alone.agent.id).toBe("agent-credit-1");
  });

  it("refuses a token minted for another server: passthrough is a binding failure", async () => {
    const token = tokenOf();
    expect(await outcomeOf(transportOf(token))).toBe("resolved");
    // The same issuer, the same key, the same agent — a different audience.
    expect(await outcomeOf(transportOf(token), { expectedAudience: OTHER_AUDIENCE })).toBe(
      "audience_mismatch",
    );
    expect(await outcomeOf(transportOf(tokenOf({ aud: OTHER_AUDIENCE })))).toBe(
      "audience_mismatch",
    );
    // Near misses are misses: no prefix, suffix or case folding.
    for (const aud of [
      `${AUDIENCE}/`,
      AUDIENCE.toUpperCase(),
      AUDIENCE.slice(0, -1),
      " " + AUDIENCE,
    ]) {
      expect(await outcomeOf(transportOf(tokenOf({ aud }))), aud).toBe("audience_mismatch");
    }
  });

  it("refuses an issuer it was not configured to trust", async () => {
    expect(await outcomeOf(transportOf(tokenOf({ iss: "idp.partner.example" })))).toBe(
      "issuer_mismatch",
    );
    expect(
      await outcomeOf(transportOf(tokenOf({ iss: "idp.partner.example" })), {
        trustedIssuers: [ISSUER, "idp.partner.example"],
      }),
    ).toBe("resolved");
  });

  it("refuses an expired token on the injected clock", async () => {
    const token = tokenOf();
    expect(await outcomeOf(transportOf(token), { now: () => FIXED_NOW + 120_000 })).toBe("expired");
    expect(await outcomeOf(transportOf(token), { now: () => FIXED_NOW + 119_999 })).toBe(
      "resolved",
    );
  });

  it("refuses a lifetime longer than the ceiling: no long-lived service token", async () => {
    expect(RESOLVER_DEFAULTS.maxTtlMs).toBe(300_000);
    const long = tokenOf({ iat: FIXED_NOW - 60_000, exp: FIXED_NOW + 600_000 });
    expect(await outcomeOf(transportOf(long))).toBe("invalid_claims");
    // Exactly at the ceiling is allowed; one millisecond past it is not.
    expect(
      await outcomeOf(transportOf(tokenOf({ iat: FIXED_NOW, exp: FIXED_NOW + 300_000 }))),
    ).toBe("resolved");
    expect(
      await outcomeOf(transportOf(tokenOf({ iat: FIXED_NOW, exp: FIXED_NOW + 300_001 }))),
    ).toBe("invalid_claims");
    expect(await outcomeOf(transportOf(long), { maxTtlMs: 660_000 })).toBe("resolved");
  });

  it("refuses delegation deeper than the ceiling", async () => {
    expect(RESOLVER_DEFAULTS.maxDelegationDepth).toBe(2);
    expect(await outcomeOf(transportOf(tokenOf({ delegationDepth: 2 })))).toBe("resolved");
    expect(await outcomeOf(transportOf(tokenOf({ delegationDepth: 3 })))).toBe("invalid_claims");
    expect(await outcomeOf(transportOf(tokenOf({ delegationDepth: 0 })))).toBe("resolved");
    expect(
      await outcomeOf(transportOf(tokenOf({ delegationDepth: 3 })), { maxDelegationDepth: 3 }),
    ).toBe("resolved");
  });

  it("takes the request context from the transport, never from the token", async () => {
    // A token cannot even carry a context: the claim set is closed, so it is refused at signing.
    expect(
      signToken(
        claimsOf({ requestContext: { branch: "astana", hour: 14, dataClass: "public" } }),
        TEST_SIGNER,
      ),
    ).toEqual({ ok: false, code: "invalid_claims" });
    // What the transport says is what the PDP sees, whatever the agent's own branch claim is.
    const principal = await principalOf(
      transportOf(tokenOf({ onBehalfOf: { userId: "u-42", roles: ["r"], branch: "almaty" } }), {
        branch: "astana",
        dataClass: "banking_secrecy",
      }),
    );
    expect(principal.requestContext).toEqual({
      branch: "astana",
      hour: 4,
      dataClass: "banking_secrecy",
    });
    // The user's own branch stays an identity fact; the target branch is a request fact.
    expect(principal.user?.branch).toBe("almaty");
  });

  it("refuses a transport context that is absent, extended or carries an hour", async () => {
    // One source for the hour: the transport may not offer a second.
    expect(
      await outcomeOf(transportWith(tokenOf(), { branch: "almaty", hour: 14, dataClass: "pii" })),
    ).toBe("invalid_transport_context");
    for (const context of [
      undefined,
      null,
      {},
      { branch: "almaty" },
      { dataClass: "pii" },
      { branch: "almaty", dataClass: "secret" },
      { branch: "", dataClass: "pii" },
      { branch: "alm‮aty", dataClass: "pii" },
      { branch: "almaty", dataClass: "pii", extra: 1 },
      { branch: "x".repeat(RESOLVER_LIMITS.maxTextLength + 1), dataClass: "pii" },
      [],
      "almaty",
    ]) {
      expect(await outcomeOf(transportWith(tokenOf(), context)), JSON.stringify(context)).toBe(
        "invalid_transport_context",
      );
    }
    for (const transport of [undefined, null, 42, "token", []]) {
      expect(await outcomeOf(transport), JSON.stringify(transport)).toBe(
        "invalid_transport_context",
      );
    }
  });

  it("reads own data properties only: no getter runs and no prototype is followed", async () => {
    const token = tokenOf();
    const viaGetter = Object.defineProperty(
      { requestContext: { branch: "almaty", dataClass: "pii" } },
      "token",
      {
        get: () => token,
        enumerable: true,
      },
    );
    expect(await outcomeOf(viaGetter)).toBe("invalid_format");
    const inherited: unknown = Object.create(transportOf(token));
    expect(await outcomeOf(inherited)).toBe("invalid_transport_context");
    const nonEnumerable = Object.defineProperty({ token }, "requestContext", {
      value: { branch: "almaty", dataClass: "pii" },
      enumerable: false,
    });
    expect(await outcomeOf(nonEnumerable)).toBe("invalid_transport_context");
    // A getter inside the context is not run either: the snapshot refuses it.
    const contextGetter = Object.defineProperty({ dataClass: "pii" }, "branch", {
      get: () => "almaty",
      enumerable: true,
    });
    expect(await outcomeOf(transportOf(token, contextGetter))).toBe("invalid_transport_context");
  });

  it("resolves a context shaped like the SDK's, with its own members alongside", async () => {
    // Regression: the transport context is the SDK's object. It carries request objects, signals
    // and methods, so it cannot be snapshotted as a whole — only the two declared cells are read.
    const sdkLike = {
      token: tokenOf(),
      requestContext: { branch: "almaty", dataClass: "pii" },
      mcpReq: { signal: new AbortController().signal, method: "tools/call", id: 7 },
      sendNotification: (): undefined => undefined,
      sendRequest: (): Promise<void> => Promise.resolve(),
      authInfo: { token: "unrelated" },
    };
    const principal = await principalOf(sdkLike);
    expect(principal.agent.id).toBe("agent-credit-1");
    expect(principal.requestContext.dataClass).toBe("pii");
  });

  it("refuses a cancelled request without producing a principal", async () => {
    expect(await outcomeOf(transportOf(tokenOf()), {}, abortedSignal())).toBe("cancelled");
    // Cancellation is checked before the token is even looked at.
    expect(await outcomeOf(undefined, {}, abortedSignal())).toBe("cancelled");
    expect(await outcomeOf(transportOf("garbage"), {}, abortedSignal())).toBe("cancelled");
  });

  it("never throws: a hostile context or a broken clock is a rejection with a code", async () => {
    const hostile = new Proxy(
      {},
      {
        getOwnPropertyDescriptor: () => {
          throw new Error("trap");
        },
      },
    );
    expect(await outcomeOf(hostile)).toBe("resolver_error");
    expect(
      await outcomeOf(transportOf(tokenOf()), {
        now: () => {
          throw new Error("clock");
        },
      }),
    ).toBe("resolver_error");
    for (const now of [
      () => Number.NaN,
      () => 1.5,
      () => -1,
      () => Number.POSITIVE_INFINITY,
      () => "now",
      () => 9e15,
    ]) {
      expect(await outcomeOf(transportOf(tokenOf()), { now })).toBe("invalid_clock");
    }
  });

  it("freezes the principal it hands over", async () => {
    const principal = await principalOf(transportOf(tokenOf()));
    expect(Object.isFrozen(principal)).toBe(true);
    expect(Object.isFrozen(principal.agent)).toBe(true);
    expect(Object.isFrozen(principal.agent.labels)).toBe(true);
    expect(Object.isFrozen(principal.user)).toBe(true);
    expect(Object.isFrozen(principal.user?.roles)).toBe(true);
    expect(Object.isFrozen(principal.requestContext)).toBe(true);
    expect(JSON.parse(JSON.stringify(principal))).toEqual(principal);
  });

  it("derives the hour from its own clock and offset, and is deterministic", async () => {
    const hourAt = async (hourOffsetMinutes: number, now: number = FIXED_NOW): Promise<number> =>
      (
        await principalOf(transportOf(tokenOf({ iat: now - 1_000, exp: now + 60_000 })), {
          hourOffsetMinutes,
          now: () => now,
        })
      ).requestContext.hour;
    expect(await hourAt(0)).toBe(4);
    expect(await hourAt(ALMATY_OFFSET_MINUTES)).toBe(9);
    // Five hours behind 04:30Z is 23:30 of the previous day.
    expect(await hourAt(-ALMATY_OFFSET_MINUTES)).toBe(23);
    expect(await hourAt(RESOLVER_LIMITS.maxHourOffsetMinutes)).toBe(18);
    expect(await hourAt(0, Date.UTC(2026, 10, 27, 23, 59, 59))).toBe(23);
    expect(await hourAt(1, Date.UTC(2026, 10, 27, 23, 59, 59))).toBe(0);
    const first = await principalOf(transportOf(tokenOf()));
    for (let round = 0; round < 10; round += 1) {
      expect(await principalOf(transportOf(tokenOf()))).toEqual(first);
    }
  });

  it("captures the verifier and the clock at construction, and demands a real signal", async () => {
    // A verifier edited after the resolver exists must not change what it decides.
    const mutable = {
      algorithm: "ed25519" as const,
      keyId: "k",
      verify: TEST_VERIFIER.verify.bind(TEST_VERIFIER),
    };
    const resolver = createIdentityPrincipalResolver({
      verifier: mutable,
      expectedAudience: AUDIENCE,
      trustedIssuers: [ISSUER],
      now: () => FIXED_NOW,
    });
    const context = transportOf(tokenOf());
    await expect(
      resolver.resolve({ transportContext: context, signal: OPEN_SIGNAL }),
    ).resolves.toBeDefined();
    mutable.verify = (): boolean => true;
    const tampered = transportOf(`${tokenOf().slice(0, -4)}AAAA`);
    await expect(
      resolver.resolve({ transportContext: tampered, signal: OPEN_SIGNAL }),
    ).rejects.toBeInstanceOf(IdentityError);
    // A verifier that answers with anything but `true` has verified nothing.
    const truthy = createIdentityPrincipalResolver({
      verifier: { algorithm: "ed25519", keyId: "k", verify: () => Promise.resolve(false) },
      expectedAudience: AUDIENCE,
      trustedIssuers: [ISSUER],
      now: () => FIXED_NOW,
    });
    await expect(
      truthy.resolve({ transportContext: context, signal: OPEN_SIGNAL }),
    ).rejects.toMatchObject({ code: "bad_signature" });
    // The port always carries a signal; a caller that drops it identifies nobody. Called
    // directly, so that an absent signal is absent rather than defaulted by a helper.
    const strict = resolverOf();
    for (const signal of [undefined, null, {}, { aborted: false }, "signal"]) {
      const code = await strict
        .resolve({ transportContext: context, signal: signal as unknown as AbortSignal })
        .then(() => "resolved")
        .catch((error: unknown) => (error instanceof IdentityError ? error.code : "other"));
      expect(code, JSON.stringify(signal)).toBe("resolver_error");
    }
  });

  it("refuses to come into existence without a bound audience, an issuer, a key or a clock", () => {
    const base = { verifier: TEST_VERIFIER, expectedAudience: AUDIENCE, trustedIssuers: [ISSUER] };
    expect(createIdentityPrincipalResolver(base)).toBeDefined();
    expect(configFieldOf({ ...base, expectedAudience: "*" })).toBe("expectedAudience");
    expect(configFieldOf({ ...base, expectedAudience: "" })).toBe("expectedAudience");
    expect(configFieldOf({ ...base, expectedAudience: ["a"] })).toBe("expectedAudience");
    expect(configFieldOf({ ...base, trustedIssuers: [] })).toBe("trustedIssuers");
    expect(configFieldOf({ ...base, trustedIssuers: ISSUER })).toBe("trustedIssuers");
    expect(
      configFieldOf({
        ...base,
        trustedIssuers: Array.from(
          { length: RESOLVER_LIMITS.maxIssuers + 1 },
          (_, i) => `i${String(i)}`,
        ),
      }),
    ).toBe("trustedIssuers");
    expect(configFieldOf({ ...base, verifier: undefined })).toBe("verifier");
    expect(configFieldOf({ ...base, verifier: {} })).toBe("verifier");
    expect(configFieldOf({ ...base, now: 42 })).toBe("now");
    expect(configFieldOf({ ...base, maxTtlMs: 999 })).toBe("maxTtlMs");
    expect(configFieldOf({ ...base, maxDelegationDepth: 9 })).toBe("maxDelegationDepth");
    expect(configFieldOf({ ...base, hourOffsetMinutes: 841 })).toBe("hourOffsetMinutes");
    expect(configFieldOf({ ...base, extra: 1 })).toBe("[key]");
    // A key named by the caller is located but never echoed.
    expect(configFieldOf({ ...base, ["evil\nINJECT"]: 1 })).toBe("[key]");
    expect(configFieldOf(undefined)).toBe("config");
    expect(configFieldOf("config")).toBe("config");
  });
});
