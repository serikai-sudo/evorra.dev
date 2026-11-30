import type { Attestations } from "@mcpshield/security-ir";

import { getLiveMcpServer, type LiveMcpServer } from "./mcp-server";

/**
 * What this deployment can honestly attest to `domainCoverage`. An attestation is not evidence
 * security-ir can check — it names who did the checking — so this file may only report mechanisms
 * that are actually standing in this process, and a domain it reports still stops at `enforced`.
 *
 * The rule it exists to keep: no attestation without a mechanism. Before this step there was no
 * live server at all, so every one of these keys had to be absent; the moment one is present it
 * means that mechanism is on the request path, not that a package implementing it was written.
 */

/** Both halves are literal `true` or the key is absent: security-ir reads nothing else. */
const ATTESTED = Object.freeze({ bound: true, verified: true } as const);

/**
 * An own data property whose value is the literal `true`, the same rule security-ir applies to the
 * attestation itself. A mechanism is reported only if the composition recorded it as standing, and
 * a getter or an inherited flag records nothing.
 */
function stands(mechanisms: unknown, key: string): boolean {
  if (typeof mechanisms !== "object" || mechanisms === null) {
    return false;
  }
  return Object.getOwnPropertyDescriptor(mechanisms, key)?.value === true;
}

/**
 * Domain 20 is deliberately missing from everything below, and not because nothing stands: the
 * login, the second factor, the role checks on the actions and the signed version register are all
 * in use. It is missing because this file reports mechanisms of the **request path**, and the
 * control plane's integrity is attested by a document instead — the signed approval of the policy
 * the server is enforcing. `passportAttestations` adds it when that document is in hand, which is
 * the only moment it is true.
 */
export function attestationsOf(live: LiveMcpServer | undefined): Attestations {
  if (live === undefined) {
    return Object.freeze({});
  }
  const mechanisms: unknown = Object.getOwnPropertyDescriptor(live, "mechanisms")?.value;
  return Object.freeze({
    // Domain 05: the identity resolver is the server's `principalResolver`, and its refusals
    // (another audience, another key, no token) are exercised by the live integration test.
    ...(stands(mechanisms, "identity") ? { identityIntegrity: ATTESTED } : {}),
    // Domain 06: the manifest was sealed over this bundle's digest and the factory bound it at
    // construction — a manifest that did not bind would have stopped the server from existing.
    ...(stands(mechanisms, "manifest") ? { toolManifest: ATTESTED } : {}),
    // Domain 22: every decision is appended to the hash chain and the checkpoint writer is
    // running, so the chain has a signed anchor rather than only a recomputable hash.
    ...(stands(mechanisms, "audit") ? { auditIntegrity: ATTESTED } : {}),
    // Domain 15: separate admission bounds and the port deadlines are in force, and the counters
    // finally have a reader — overload is observable instead of merely fail-closed.
    ...(stands(mechanisms, "resilience") ? { resourceResilience: ATTESTED } : {}),
  });
}

/** The attestations of the running process, or none when there is no live server. */
export async function getLiveAttestations(): Promise<Attestations> {
  const result = await getLiveMcpServer();
  return attestationsOf(result.ok ? result.live : undefined);
}
