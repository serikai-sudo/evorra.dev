import type { EnvSource } from "@mcpshield/config/env";
import { createOperatorAuthFromEnv, type OperatorAuthFromEnvResult } from "@mcpshield/identity";

/**
 * The operator contour of step 20a, built once for the process.
 *
 * Everything the control plane needs for its own people comes from one call: the resolver that
 * authenticates a session token, the signer that mints one after a successful login, and the port
 * that wraps and unwraps TOTP seeds. They share a key and an audience, so building them together
 * removes the chance of pairing a signer with a resolver that would reject what it signs.
 *
 * This key is not the evidence key. A passport, a tool manifest, a checkpoint and a policy version
 * are signed with `MCPSHIELD_EVIDENCE_PRIVATE_KEY`; a session token is signed with
 * `MCPSHIELD_OPERATOR_SESSION_KEY`. Logging in is a frequent path with a form on it, and a leak
 * there must not become a leak of the signatures a regulator relies on.
 *
 * A failure is remembered. A deployment with a malformed key must not rebuild on every request,
 * and the page it serves says the same thing each time.
 */

export type OperatorAuthResult = OperatorAuthFromEnvResult;

let instance: OperatorAuthResult | undefined;

export function getOperatorAuth(): OperatorAuthResult {
  instance ??= createOperatorAuthFromEnv(process.env);
  return instance;
}

/** Test seam: a contour built from a given source, without touching the singleton. */
export function createOperatorAuth(source: EnvSource): OperatorAuthResult {
  return createOperatorAuthFromEnv(source);
}
