/**
 * @mcpshield/egress-guard — outbound network control for generated servers.
 * Step egress-guard.1: a deterministic, deny-by-default decision engine over the
 * `NetworkPolicySpec` lowered from the Security IR, with host matching on the IR's own literal
 * grammar. Wiring into the upstream path of a server is the next step.
 */
export { createEgressGuard, GUARD_LIMITS } from "./guard";
export { classifyHost, type HostKind, hostMatches, isRequestHost, matchHost } from "./host-match";
export {
  type EgressDenialReason,
  type EgressDestination,
  type EgressGuard,
  EgressGuardError,
  type EgressMatch,
  type EgressVerdict,
} from "./types";
