import {
  hostSchema,
  isLoopbackHost,
  isSafeText,
  type NetworkPolicySpec,
  type NetworkZone,
  portSchema,
  protocolSchema,
  snapshotPlain,
  zoneSchema,
} from "@mcpshield/security-ir";
import { z } from "zod";

import { classifyHost, type HostKind, hostKey, hostMatches, isRequestHost } from "./host-match";
import {
  type EgressDenialReason,
  type EgressGuard,
  EgressGuardError,
  type EgressMatch,
  type EgressVerdict,
} from "./types";

/**
 * The decision engine over a `NetworkPolicySpec`: a connection is allowed iff some permit of the
 * tool names the requested host (by the IR's own literal grammar), port and protocol; everything
 * else is denied. Rules are not re-evaluated here: egress happens only inside a tool call the
 * PDP allowed, so the static set `permits − withheld` is exactly the admissible set (see
 * CLAUDE.md, egress-guard). Pure and deterministic: no clock, no randomness, no state.
 */

export const GUARD_LIMITS = Object.freeze({
  maxEntries: 8_192,
  maxName: 256,
  maxHostLength: 253,
} as const);

const name = z
  .string()
  .min(1)
  .max(GUARD_LIMITS.maxName)
  .refine((value) => isSafeText(value, false));

const permitSchema = z.strictObject({
  tool: name,
  endpoint: name,
  host: hostSchema,
  port: portSchema,
  protocol: protocolSchema,
  zone: zoneSchema,
  rule: name,
  sources: z.array(name).max(GUARD_LIMITS.maxEntries),
});

const restrictionSchema = z.strictObject({
  tool: name,
  rule: name,
  sources: z.array(name).max(GUARD_LIMITS.maxEntries),
});

const withheldSchema = z.strictObject({
  tool: name,
  endpoint: name,
  reason: z.enum(["tool_not_invocable", "handles_restricted_class"]),
});

const specSchema = z.strictObject({
  version: z.literal("net-v1"),
  defaultAction: z.literal("deny"),
  permits: z.array(permitSchema).max(GUARD_LIMITS.maxEntries),
  restrictions: z.array(restrictionSchema).max(GUARD_LIMITS.maxEntries),
  withheld: z.array(withheldSchema).max(GUARD_LIMITS.maxEntries),
}) satisfies z.ZodType<NetworkPolicySpec>;

const destinationSchema = z.strictObject({
  tool: name,
  host: z.string().max(GUARD_LIMITS.maxHostLength).refine(isRequestHost),
  port: portSchema,
  protocol: protocolSchema,
});

/** The only names an error may echo: fields of the spec schema. Everything else becomes `[key]`. */
const SPEC_FIELDS: ReadonlySet<string> = new Set([
  "version",
  "defaultAction",
  "permits",
  "restrictions",
  "withheld",
  "tool",
  "endpoint",
  "host",
  "port",
  "protocol",
  "zone",
  "rule",
  "sources",
  "reason",
]);

/** Schema field names and array indices only (as security-ir's `safePath`): keys are caller text. */
function fieldOf(path: readonly PropertyKey[]): string {
  const segments = path.map((segment) => {
    if (typeof segment === "number") {
      return String(segment);
    }
    return typeof segment === "string" && SPEC_FIELDS.has(segment) ? segment : "[key]";
  });
  return segments.length === 0 ? "spec" : segments.join(".");
}

/** An unknown key is located (zod leaves the issue path at the object) but never named. */
function fieldOfIssue(issue: z.core.$ZodIssue): string {
  const keys = issue.code === "unrecognized_keys" ? issue.keys.slice(0, 1) : [];
  return fieldOf([...issue.path, ...keys]);
}

function deepFreeze<T>(value: T): T {
  if (typeof value === "object" && value !== null && !Object.isFrozen(value)) {
    Object.freeze(value);
    for (const key of Object.keys(value)) {
      deepFreeze(Reflect.get(value, key));
    }
  }
  return value;
}

function compareText(left: string, right: string): number {
  if (left === right) {
    return 0;
  }
  return left < right ? -1 : 1;
}

function sortedUnique(values: Iterable<string>): readonly string[] {
  return Object.freeze([...new Set(values)].sort(compareText));
}

// --- Index ------------------------------------------------------------------------------------

type Entry = {
  readonly endpoint: string;
  readonly zone: NetworkZone;
  readonly rules: Set<string>;
};

type WildcardEntry = {
  readonly pattern: HostKind;
  readonly port: number;
  readonly protocol: string;
  readonly entry: Entry;
};

type ToolIndex = {
  /** `hostKey\0port\0protocol` → endpoint id → entry (several endpoint ids may share a destination). */
  readonly exact: Map<string, Map<string, Entry>>;
  /** `port\0protocol` → wildcard patterns to scan, sorted by endpoint id. */
  readonly wildcards: Map<string, WildcardEntry[]>;
  readonly restrictions: Set<string>;
};

const SEP = "\u0000";

function destinationKey(host: string, port: number, protocol: string): string {
  return `${host}${SEP}${String(port)}${SEP}${protocol}`;
}

function parseSpec(raw: unknown): NetworkPolicySpec {
  const snapshot = snapshotPlain(raw);
  if (!snapshot.ok) {
    throw new EgressGuardError(fieldOf(snapshot.path));
  }
  const parsed = specSchema.safeParse(snapshot.value);
  if (!parsed.success) {
    const issue = parsed.error.issues[0];
    throw new EgressGuardError(issue === undefined ? "spec" : fieldOfIssue(issue));
  }
  const spec = parsed.data;

  // Invariants the lowering guarantees; a hand-edited spec that breaks them is refused.
  const destinationOfEndpoint = new Map<string, string>();
  const zoneOfDestination = new Map<string, NetworkZone>();
  for (const [index, permit] of spec.permits.entries()) {
    const pattern = classifyHost(permit.host);
    if (pattern === undefined) {
      // Unreachable after `hostSchema`; kept so a grammar drift between the two fails closed.
      throw new EgressGuardError(`permits.${String(index)}.host`);
    }
    if (isLoopbackHost(permit.host) !== (permit.zone === "loopback")) {
      throw new EgressGuardError(`permits.${String(index)}.zone`);
    }
    const target = destinationKey(hostKey(pattern), permit.port, permit.protocol);
    const destination = `${target}${SEP}${permit.zone}`;
    const endpointKey = `${permit.tool}${SEP}${permit.endpoint}`;
    const known = destinationOfEndpoint.get(endpointKey);
    if (known !== undefined && known !== destination) {
      throw new EgressGuardError(`permits.${String(index)}.endpoint`);
    }
    destinationOfEndpoint.set(endpointKey, destination);
    const zoneKey = `${permit.tool}${SEP}${target}`;
    const zone = zoneOfDestination.get(zoneKey);
    if (zone !== undefined && zone !== permit.zone) {
      throw new EgressGuardError(`permits.${String(index)}.zone`);
    }
    zoneOfDestination.set(zoneKey, permit.zone);
  }
  for (const [index, withheld] of spec.withheld.entries()) {
    if (destinationOfEndpoint.has(`${withheld.tool}${SEP}${withheld.endpoint}`)) {
      throw new EgressGuardError(`withheld.${String(index)}`);
    }
  }
  return spec;
}

function buildIndex(spec: NetworkPolicySpec): {
  readonly tools: Map<string, ToolIndex>;
  readonly known: Set<string>;
} {
  const tools = new Map<string, ToolIndex>();
  const known = new Set<string>();
  const indexOf = (tool: string): ToolIndex => {
    const existing = tools.get(tool);
    if (existing !== undefined) {
      return existing;
    }
    const created: ToolIndex = { exact: new Map(), wildcards: new Map(), restrictions: new Set() };
    tools.set(tool, created);
    return created;
  };
  for (const permit of spec.permits) {
    known.add(permit.tool);
    const pattern = classifyHost(permit.host);
    if (pattern === undefined) {
      throw new EgressGuardError("permits"); // already refused by parseSpec
    }
    const index = indexOf(permit.tool);
    if (pattern.kind === "wildcard") {
      const group = `${String(permit.port)}${SEP}${permit.protocol}`;
      const bucket = index.wildcards.get(group) ?? [];
      index.wildcards.set(group, bucket);
      const existing = bucket.find((candidate) => candidate.entry.endpoint === permit.endpoint);
      if (existing === undefined) {
        bucket.push({
          pattern,
          port: permit.port,
          protocol: permit.protocol,
          entry: { endpoint: permit.endpoint, zone: permit.zone, rules: new Set([permit.rule]) },
        });
      } else {
        existing.entry.rules.add(permit.rule);
      }
      continue;
    }
    const key = destinationKey(hostKey(pattern), permit.port, permit.protocol);
    const byEndpoint = index.exact.get(key) ?? new Map<string, Entry>();
    index.exact.set(key, byEndpoint);
    const entry = byEndpoint.get(permit.endpoint);
    if (entry === undefined) {
      byEndpoint.set(permit.endpoint, {
        endpoint: permit.endpoint,
        zone: permit.zone,
        rules: new Set([permit.rule]),
      });
    } else {
      entry.rules.add(permit.rule);
    }
  }
  for (const restriction of spec.restrictions) {
    known.add(restriction.tool);
    indexOf(restriction.tool).restrictions.add(restriction.rule);
  }
  for (const withheld of spec.withheld) {
    known.add(withheld.tool);
  }
  for (const index of tools.values()) {
    for (const bucket of index.wildcards.values()) {
      bucket.sort((left, right) => compareText(left.entry.endpoint, right.entry.endpoint));
    }
  }
  return { tools, known };
}

// --- Guard ------------------------------------------------------------------------------------

function deny(reason: EgressDenialReason): EgressVerdict {
  return Object.freeze({ allowed: false, reason });
}

/**
 * Validates the spec (plain-data snapshot, strict schema, lowering invariants) and indexes it.
 * Throws `EgressGuardError` synchronously on an invalid spec; the returned guard never throws.
 */
export function createEgressGuard(spec: unknown): EgressGuard {
  const parsed = deepFreeze(parseSpec(spec));
  const { tools, known } = buildIndex(parsed);

  const decide = (destination: unknown): EgressVerdict => {
    const snapshot = snapshotPlain(destination);
    if (!snapshot.ok) {
      return deny("invalid_request");
    }
    const request = destinationSchema.safeParse(snapshot.value);
    if (!request.success) {
      return deny("invalid_request");
    }
    const { tool, host, port, protocol } = request.data;
    if (!known.has(tool)) {
      return deny("unknown_tool");
    }
    const index = tools.get(tool);
    const requested = classifyHost(host);
    if (index === undefined || requested === undefined) {
      return deny("no_destination");
    }
    const matched: Entry[] = [];
    const exact = index.exact.get(destinationKey(hostKey(requested), port, protocol));
    if (exact !== undefined) {
      matched.push(...exact.values());
    }
    for (const candidate of index.wildcards.get(`${String(port)}${SEP}${protocol}`) ?? []) {
      if (hostMatches(candidate.pattern, requested)) {
        matched.push(candidate.entry);
      }
    }
    if (matched.length === 0) {
      return deny("no_destination");
    }
    matched.sort((left, right) => compareText(left.endpoint, right.endpoint));
    const matches: readonly EgressMatch[] = Object.freeze(
      matched.map((entry) => Object.freeze({ endpoint: entry.endpoint, zone: entry.zone })),
    );
    return Object.freeze({
      allowed: true,
      tool,
      matches,
      rules: sortedUnique(matched.flatMap((entry) => [...entry.rules])),
      restrictions: sortedUnique(index.restrictions),
    });
  };

  const check = (destination: unknown): EgressVerdict => {
    try {
      return decide(destination);
    } catch {
      return deny("guard_error");
    }
  };

  return Object.freeze({ spec: parsed, check });
}
