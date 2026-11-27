import { isValidHost, parseIpv6 } from "@mcpshield/security-ir";

/**
 * Host classification and matching on top of the IR's own host grammar (`isValidHost`,
 * `parseIpv6` from security-ir): the guard accepts exactly the literals the IR accepts and
 * compares them the way the IR means them. No case folding, no DNS, no CIDR: a declared
 * destination is a literal, and the connection must name that literal.
 */

export type HostKind =
  | { readonly kind: "name"; readonly labels: readonly string[] }
  | { readonly kind: "wildcard"; readonly suffix: readonly string[] }
  | { readonly kind: "ipv4"; readonly address: string }
  | { readonly kind: "ipv6"; readonly groups: readonly number[] };

const ALL_DIGITS = /^\d+$/;

/**
 * Classifies a host that passes the IR grammar; `undefined` for everything else (uppercase, a
 * trailing dot, brackets, a port suffix, decimal or hex spellings of addresses, embedded IPv4,
 * zone indexes, control or bidi characters). IPv6 is parsed to its eight groups, so every
 * spelling of one address classifies equally.
 */
export function classifyHost(host: unknown): HostKind | undefined {
  if (typeof host !== "string" || !isValidHost(host)) {
    return undefined;
  }
  const groups = parseIpv6(host);
  if (groups !== undefined) {
    return { kind: "ipv6", groups };
  }
  if (host.startsWith("*.")) {
    return { kind: "wildcard", suffix: host.slice(2).split(".") };
  }
  const labels = host.split(".");
  // A valid host that is neither IPv6 nor a hostname is an IPv4 literal: the hostname grammar
  // refuses an all-digit last label, and the IPv4 grammar admits no other spelling.
  if (ALL_DIGITS.test(labels[labels.length - 1] ?? "")) {
    return { kind: "ipv4", address: host };
  }
  return { kind: "name", labels };
}

/**
 * A kind-prefixed canonical key for exact lookups: every spelling of one IPv6 address yields the
 * same key, and two kinds never collide (a `\u0000` separates kind and literal).
 */
export function hostKey(host: HostKind): string {
  switch (host.kind) {
    case "name":
      return `name\u0000${host.labels.join(".")}`;
    case "wildcard":
      return `wildcard\u0000${host.suffix.join(".")}`;
    case "ipv4":
      return `ipv4\u0000${host.address}`;
    case "ipv6":
      return `ipv6\u0000${host.groups.map((group) => group.toString(16)).join(":")}`;
  }
}

/** A host a connection may name: a valid literal that is not a wildcard pattern. */
export function isRequestHost(host: unknown): boolean {
  return typeof host === "string" && isValidHost(host) && !host.startsWith("*.");
}

function sameLabels(left: readonly string[], right: readonly string[]): boolean {
  return left.length === right.length && left.every((label, index) => right[index] === label);
}

/**
 * Whether the declared `pattern` covers the requested `host`. Same-kind literals compare exactly
 * (IPv6 by groups); a `*.suffix` pattern covers names with exactly one more label than the
 * suffix; different kinds never match (`localhost`, `127.0.0.1` and `::1` are three literals).
 */
export function hostMatches(pattern: HostKind, host: HostKind): boolean {
  switch (host.kind) {
    case "wildcard":
      return false;
    case "ipv4":
      return pattern.kind === "ipv4" && pattern.address === host.address;
    case "ipv6":
      return (
        pattern.kind === "ipv6" &&
        pattern.groups.length === host.groups.length &&
        pattern.groups.every((group, index) => host.groups[index] === group)
      );
    case "name":
      if (pattern.kind === "name") {
        return sameLabels(pattern.labels, host.labels);
      }
      if (pattern.kind === "wildcard") {
        return (
          host.labels.length === pattern.suffix.length + 1 &&
          pattern.suffix.every((label, index) => host.labels[index + 1] === label)
        );
      }
      return false;
  }
}

/** Convenience over string literals: both must classify, and the request host may not be a pattern. */
export function matchHost(pattern: string, host: string): boolean {
  const declared = classifyHost(pattern);
  const requested = classifyHost(host);
  return declared !== undefined && requested !== undefined && hostMatches(declared, requested);
}
