import { compareCodeUnits, deepFreeze, sortedUniqueCanonical } from "./canonical";
import { coversChannel, restrictedClasses, toolsOf } from "./flow-semantics";
import { handlesRestrictedClassProjected, isInvocableProjected } from "./lower-dataflow";
import type {
  IRRule,
  LayerEnforcement,
  Lowering,
  LoweringResult,
  NetworkPermit,
  NetworkPolicySpec,
  NetworkRestriction,
  NetworkWithheld,
  SecurityPolicyIR,
} from "./types";
import { validateIR } from "./validate";

/**
 * IR → network policy: the egress allow-list of the generated server, deny-by-default. A permit
 * opens one declared destination of a tool while an IR allow rule applies to the request; a
 * restriction closes every destination of the tool while an IR deny rule applies (the
 * egress-guard evaluates the referenced rules, so the layer's behaviour is the IR's). Two static
 * invariants sit on top: a tool no rule can ever allow gets no destination at all, and a tool
 * that handles a class the IR restricts somewhere gets no external destination.
 */

function lowerValid(ir: SecurityPolicyIR): LoweringResult<NetworkPolicySpec> {
  if (ir.rules.some((rule) => rule.obligations.length > 0)) {
    return { ok: false, code: "unsupported_obligation" };
  }
  const restricted = restrictedClasses(ir);
  if (restricted === undefined) {
    return { ok: false, code: "unsupported_construct" };
  }
  const permits: NetworkPermit[] = [];
  const restrictions: NetworkRestriction[] = [];
  const withheld: NetworkWithheld[] = [];
  for (const tool of toolsOf(ir).values()) {
    if (tool.endpoints.length === 0) {
      continue;
    }
    const channel = { kind: "tool", tool: tool.id } as const;
    if (!isInvocableProjected(ir, tool.id)) {
      for (const endpoint of tool.endpoints) {
        withheld.push({ tool: tool.id, endpoint: endpoint.id, reason: "tool_not_invocable" });
      }
      continue;
    }
    const handlesRestricted = handlesRestrictedClassProjected(ir, tool, restricted);
    const allows = ir.rules.filter(
      (rule) => rule.effect === "allow" && coversChannel(rule, channel),
    );
    const denies = ir.rules.filter(
      (rule) => rule.effect === "deny" && coversChannel(rule, channel),
    );
    for (const endpoint of tool.endpoints) {
      if (endpoint.zone === "external" && handlesRestricted) {
        withheld.push({ tool: tool.id, endpoint: endpoint.id, reason: "handles_restricted_class" });
        continue;
      }
      for (const rule of allows) {
        permits.push({
          tool: tool.id,
          endpoint: endpoint.id,
          host: endpoint.host,
          port: endpoint.port,
          protocol: endpoint.protocol,
          zone: endpoint.zone,
          rule: rule.id,
          sources: [rule.id],
        });
      }
    }
    for (const rule of denies) {
      restrictions.push({ tool: tool.id, rule: rule.id, sources: [rule.id] });
    }
  }
  const spec: NetworkPolicySpec = {
    version: "net-v1",
    defaultAction: "deny",
    permits: sortedUniqueCanonical(permits),
    restrictions: sortedUniqueCanonical(restrictions),
    withheld: sortedUniqueCanonical(withheld),
  };
  const artifacts = new Map<string, string[]>(ir.rules.map((rule) => [rule.id, []]));
  spec.permits.forEach((permit, index) => {
    artifacts.get(permit.rule)?.push(`permits[${String(index)}]`);
  });
  spec.restrictions.forEach((restriction, index) => {
    artifacts.get(restriction.rule)?.push(`restrictions[${String(index)}]`);
  });
  return deepFreeze({
    ok: true,
    output: spec,
    trace: [...artifacts.entries()]
      .sort(([left], [right]) => compareCodeUnits(left, right))
      .map(([ruleId, list]) => ({ ruleId, artifacts: list })),
  });
}

/**
 * How the network layer enforces a rule: exact (it references the rule) wherever the rule
 * concerns a tool with destinations; otherwise the rule has no network projection.
 */
export function networkEnforcement(rule: IRRule, ir: SecurityPolicyIR): LayerEnforcement {
  if (!rule.actions.includes("invoke")) {
    return "not_applicable";
  }
  const concerned = [...toolsOf(ir).values()].some(
    (tool) =>
      tool.endpoints.length > 0 &&
      coversChannel(rule, { kind: "tool", tool: tool.id }) &&
      isInvocableProjected(ir, tool.id),
  );
  return concerned ? "full" : "not_applicable";
}

function lower(input: unknown): LoweringResult<NetworkPolicySpec> {
  try {
    const validated = validateIR(input);
    return validated.ok ? lowerValid(validated.ir) : { ok: false, code: "invalid_ir" };
  } catch {
    return { ok: false, code: "lowering_error" };
  }
}

/** IR → network policy spec (egress allow-list). */
export const networkLowering: Lowering<NetworkPolicySpec> = Object.freeze({
  layer: "network",
  lower,
});
