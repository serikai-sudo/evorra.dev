import type {
  AgentPrincipal as FactoryAgentPrincipal,
  PrincipalResolver as FactoryPrincipalResolver,
  RequestContext as FactoryRequestContext,
  ResolvedPrincipal as FactoryResolvedPrincipal,
  UserPrincipal as FactoryUserPrincipal,
} from "@mcpshield/server-factory";
import type { DataClassId } from "@mcpshield/security-ir";
import { describe, expect, it } from "vitest";
import { z } from "zod";

import { createIdentityPrincipalResolver, RESOLVER_LIMITS } from "./resolver";
import { TOKEN_LIMITS } from "./token";
import { AUDIENCE, ISSUER, OPEN_SIGNAL, TEST_VERIFIER, tokenOf, transportOf } from "./test-support";
import type {
  AgentPrincipal,
  PrincipalResolver,
  RequestContext,
  ResolvedPrincipal,
  UserPrincipal,
} from "./types";

/**
 * The identity package mirrors server-factory's principal port instead of importing it (no runtime
 * coupling). These checks run in `tsc` (pnpm typecheck): a drift between the two definitions is a
 * type error, not just a failing test.
 */

/** Mutual assignability: neither side has a member, variant or required field the other lacks. */
type Same<A, B> = [A] extends [B] ? ([B] extends [A] ? true : false) : false;

const principalsAreIdentical: Same<ResolvedPrincipal, FactoryResolvedPrincipal> = true;
const resolversAreIdentical: Same<PrincipalResolver, FactoryPrincipalResolver> = true;
const contextsAreIdentical: Same<RequestContext, FactoryRequestContext> = true;
const agentsAreIdentical: Same<AgentPrincipal, FactoryAgentPrincipal> = true;
const usersAreIdentical: Same<UserPrincipal, FactoryUserPrincipal> = true;
/** The data class the factory keys on is the one the IR declares. */
const classesAreIdentical: Same<DataClassId, FactoryRequestContext["dataClass"]> = true;

/** The factory's own limits on what a resolver may answer (`factory.ts` principalSchema). */
const factoryText = z.string().min(1).max(4_096);
const factoryTextSet = z.array(factoryText).max(1_000);
const factoryPrincipalSchema = z.strictObject({
  agent: z.strictObject({ id: factoryText, labels: factoryTextSet }),
  user: z
    .strictObject({ id: factoryText, roles: factoryTextSet, branch: factoryText })
    .exactOptional(),
  requestContext: z.strictObject({
    branch: factoryText,
    hour: z.int().min(0).max(23),
    dataClass: z.enum(["public", "internal", "pii", "banking_secrecy"]),
  }),
});

describe("contract with @mcpshield/server-factory", () => {
  it("the principal, the resolver and the request context are identical types", () => {
    expect([
      principalsAreIdentical,
      resolversAreIdentical,
      contextsAreIdentical,
      agentsAreIdentical,
      usersAreIdentical,
      classesAreIdentical,
    ]).toEqual([true, true, true, true, true, true]);
  });

  it("the identity resolver satisfies the factory's principalResolver port", () => {
    const resolver = createIdentityPrincipalResolver({
      verifier: TEST_VERIFIER,
      expectedAudience: AUDIENCE,
      trustedIssuers: [ISSUER],
    }) satisfies FactoryPrincipalResolver;
    expect(typeof resolver.resolve).toBe("function");
    // The port is the whole surface: nothing else is offered to the factory.
    expect(Object.keys(resolver)).toEqual(["resolve"]);
    expect(Object.isFrozen(resolver)).toBe(true);
  });

  it("what it answers passes the factory's own strict validation", async () => {
    const resolver = createIdentityPrincipalResolver({
      verifier: TEST_VERIFIER,
      expectedAudience: AUDIENCE,
      trustedIssuers: [ISSUER],
      now: () => Date.now(),
    });
    const token = tokenOf({ iat: Date.now() - 1_000, exp: Date.now() + 60_000 });
    const principal: FactoryResolvedPrincipal = await resolver.resolve({
      transportContext: transportOf(token),
      signal: OPEN_SIGNAL,
    });
    const parsed = factoryPrincipalSchema.safeParse(JSON.parse(JSON.stringify(principal)));
    expect(parsed.success).toBe(true);
    // Identity is the stricter of the two, and must stay so: anything it admits the factory must
    // admit as well. The factory's numbers are copied here, so this pins the direction, not drift.
    expect(RESOLVER_LIMITS.maxTextLength).toBeLessThanOrEqual(4_096);
    expect(TOKEN_LIMITS.maxTextLength).toBeLessThanOrEqual(4_096);
    expect(TOKEN_LIMITS.maxAgentLabels).toBeLessThanOrEqual(1_000);
    expect(TOKEN_LIMITS.maxRoles).toBeLessThanOrEqual(1_000);
    // An agent without a user is accepted by the factory too: the key is absent, not undefined.
    const alone = await resolver.resolve({
      transportContext: transportOf(
        tokenOf({ iat: Date.now() - 1_000, exp: Date.now() + 60_000, onBehalfOf: undefined }),
      ),
      signal: OPEN_SIGNAL,
    });
    expect(factoryPrincipalSchema.safeParse(JSON.parse(JSON.stringify(alone))).success).toBe(true);
    expect("user" in alone).toBe(false);
  });
});
