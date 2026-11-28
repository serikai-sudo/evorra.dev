import {
  IdentityError,
  type IdentityTransportContext,
  type PrincipalResolver as IdentityResolver,
} from "@mcpshield/identity";
import type { PrincipalResolver } from "@mcpshield/server-factory";

/**
 * The one seam between the server factory and `@mcpshield/identity`, and it lives here rather than
 * in either package: the factory hands its handler's own SDK context to `principalResolver.resolve`
 * untouched, while identity reads exactly two own data properties off it — `token` and
 * `requestContext` — and refuses anything else. Neither side can be the one to bridge that
 * (`server-factory -> identity` would close a turbo cycle through identity's dev edge back), so the
 * composition that owns both does it.
 *
 * What the adapter is allowed to decide: where the token and the request context come from. What it
 * must not decide: anything about the identity itself. It builds the two cells, hands them over and
 * reports identity's own verdict — so a token for another audience, signed by another key or past
 * its TTL is refused by identity, not by this file.
 */

export type RequestProvenance = IdentityTransportContext["requestContext"];

export type TransportReaders = {
  /** The bearer token of this request, or `undefined` when the transport carries none. */
  readonly extractToken: (transportContext: unknown) => string | undefined;
  /**
   * Trusted server-side state for this request: the target branch and the data class. Never
   * derived from anything the calling agent controls — policies key on these values.
   */
  readonly extractContext: (transportContext: unknown) => RequestProvenance | undefined;
};

export type IdentityAdapterConfig = TransportReaders & {
  readonly identity: IdentityResolver;
};

/**
 * Wraps the identity resolver so the factory's port is satisfied. Every refusal is a rejection
 * carrying identity's own error, because the factory treats any rejection the same way — one
 * `upstream_error` with `principal_resolve_failed` and the fixed "Access check failed" answer — and
 * a request with no token must be indistinguishable from one whose token did not verify.
 */
export function createIdentityPrincipalResolverAdapter(
  config: IdentityAdapterConfig,
): PrincipalResolver {
  const { identity, extractToken, extractContext } = config;
  return Object.freeze({
    resolve: async (input: {
      readonly transportContext: unknown;
      readonly signal: AbortSignal;
    }): Promise<Awaited<ReturnType<PrincipalResolver["resolve"]>>> => {
      let token: string | undefined;
      let requestContext: RequestProvenance | undefined;
      try {
        token = extractToken(input.transportContext);
        requestContext = extractContext(input.transportContext);
      } catch {
        // A reader that throws has not identified anybody; it is not a reason to let a request in.
        throw new IdentityError("resolver_error");
      }
      if (token === undefined || requestContext === undefined) {
        throw new IdentityError("invalid_transport_context");
      }
      // Own data properties on a fresh object: identity reads them with a descriptor, so a getter
      // or a prototype chain would be ignored and every call would fail closed.
      const transportContext: IdentityTransportContext = { token, requestContext };
      return identity.resolve({ transportContext, signal: input.signal });
    },
  });
}
