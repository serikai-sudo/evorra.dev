import type { NetworkPolicySpec, NetworkZone } from "@mcpshield/security-ir";

/**
 * Public contract of the egress guard: a deterministic decision about one outbound connection
 * of one tool, taken against a `NetworkPolicySpec` lowered from the Security IR.
 */

/** One outbound connection a tool implementation is about to open. */
export type EgressDestination = {
  readonly tool: string;
  /** A host literal exactly as the IR writes it: lowercase DNS name, IPv4 or IPv6; no port, no URL. */
  readonly host: string;
  readonly port: number;
  /** Scheme-like token, lowercase (`https`, `redis`). */
  readonly protocol: string;
};

export type EgressDenialReason =
  /** The destination did not pass the input schema (shape, host grammar, port range, protocol). */
  | "invalid_request"
  /** The spec names the tool nowhere: no permit, no restriction, no withheld destination. */
  | "unknown_tool"
  /** No permit of the tool opens this host, port and protocol. */
  | "no_destination"
  /** The guard itself failed; the decision fails closed. */
  | "guard_error";

export type EgressMatch = {
  readonly endpoint: string;
  readonly zone: NetworkZone;
};

export type EgressVerdict =
  | {
      readonly allowed: true;
      readonly tool: string;
      /** The declared destinations the request matched, in endpoint-id order. */
      readonly matches: readonly EgressMatch[];
      /** IR allow rules whose permits opened the destination, sorted. */
      readonly rules: readonly string[];
      /** IR deny rules covering the tool; the PDP applied them before the call reached here. */
      readonly restrictions: readonly string[];
    }
  | { readonly allowed: false; readonly reason: EgressDenialReason };

export type EgressGuard = {
  /** The validated, frozen spec the guard decides over. */
  readonly spec: NetworkPolicySpec;
  /** Never throws; deny-by-default. */
  readonly check: (destination: unknown) => EgressVerdict;
};

/** Thrown only by `createEgressGuard`; the message names a schema field or index, never a value. */
export class EgressGuardError extends Error {
  readonly code = "invalid_spec";
  readonly field: string;

  constructor(field: string) {
    super(`invalid_spec: ${field}`);
    this.name = "EgressGuardError";
    this.field = field;
  }
}
