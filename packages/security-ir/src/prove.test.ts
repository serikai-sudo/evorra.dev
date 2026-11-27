import type { CompileProposal, CompilerContext } from "@mcpshield/policy-compiler";
import { describe, expect, it } from "vitest";

import { canonicalJson, contentId } from "./canonical";
import { createFlowOracle, requestLattice } from "./flow-semantics";
import { liftToIR, type IRVocabulary } from "./lift";
import {
  type LatticePoint,
  MAX_PROPERTIES,
  PROOF_ASSUMPTIONS,
  PROOF_BUDGET,
  PROOF_SINKS,
  type ProofProperty,
  type ProofReport,
  type PropertyProof,
  proveProperties,
} from "./prove";
import { evaluateIR, type IRRequest, ruleApplies } from "./semantics";
import {
  CORPUS,
  NORTH_STAR_CONTEXT,
  NORTH_STAR_FULL_VOCABULARY,
  NORTH_STAR_PROPOSAL,
  NORTH_STAR_RULES,
  NORTH_STAR_VOCABULARY_WITH_EXTERNAL,
  RATES_PROPOSAL,
  RATES_VOCABULARY,
} from "./test-support";
import type { FlowChannel, SecurityPolicyIR, ToolDecl } from "./types";
import { buildRule, DATA_CLASSES, validateIR } from "./validate";

// --- Fixtures ----------------------------------------------------------------------------------

function irOf(proposal: CompileProposal, vocabulary: IRVocabulary): SecurityPolicyIR {
  const lifted = liftToIR(proposal, vocabulary);
  if (!lifted.ok) {
    throw new Error(lifted.code);
  }
  return lifted.ir;
}

function canonical(input: unknown): SecurityPolicyIR {
  const validated = validateIR(input);
  if (!validated.ok) {
    throw new Error(validated.path);
  }
  return validated.ir;
}

const northStar = irOf(NORTH_STAR_PROPOSAL, NORTH_STAR_FULL_VOCABULARY);
const withBureau = irOf(NORTH_STAR_PROPOSAL, NORTH_STAR_VOCABULARY_WITH_EXTERNAL);
const rates = irOf(RATES_PROPOSAL, RATES_VOCABULARY);

/** Every agent may invoke every tool: the permissive mistake. */
const permissive = irOf(
  {
    kind: "policies",
    rules: [{ effect: "permit", actions: ["invokeTool"], resource: { anyTool: true } }],
  },
  NORTH_STAR_FULL_VOCABULARY,
);

/** The north-star allow without its secrecy forbids, with the external bureau declared. */
const noSecrecyForbid = irOf(
  { kind: "policies", rules: NORTH_STAR_RULES.slice(0, 1) },
  NORTH_STAR_VOCABULARY_WITH_EXTERNAL,
);

const secrecyForbid = NORTH_STAR_RULES[2];
if (secrecyForbid === undefined) {
  throw new Error("fixture");
}

/** The secrecy forbid written for support agents only: a credit officer bypasses it. */
const labelScopedDeny = irOf(
  {
    kind: "policies",
    rules: [...NORTH_STAR_RULES.slice(0, 2), { ...secrecyForbid, principalLabels: ["support"] }],
  },
  NORTH_STAR_FULL_VOCABULARY,
);

/** Direct data reads for everyone, with a pii forbid that binds support agents only. */
const dataLabelScopedDeny = irOf(
  {
    kind: "policies",
    rules: [
      { effect: "permit", actions: ["readData"], resource: { anyData: true } },
      {
        effect: "forbid",
        principalLabels: ["support"],
        actions: ["readData"],
        resource: { dataClass: "pii" },
      },
    ],
  },
  NORTH_STAR_CONTEXT,
);

/** Direct data writes for everyone, with a pii forbid that binds only users holding a role. */
const writeRoleScopedDeny = irOf(
  {
    kind: "policies",
    rules: [
      { effect: "permit", actions: ["writeData"], resource: { anyData: true } },
      {
        effect: "forbid",
        actions: ["writeData"],
        resource: { dataClass: "pii" },
        conditions: { onBehalfOfRoles: ["credit_officer"] },
      },
    ],
  },
  NORTH_STAR_CONTEXT,
);

/** The north-star allow granted only when NO user is acted for (valid IR; the compiler cannot write it). */
const notActingForUser = canonical({
  ...northStar,
  rules: northStar.rules.map((rule) =>
    rule.effect === "allow"
      ? buildRule({
          effect: "allow",
          subject: rule.subject,
          actions: rule.actions,
          target: rule.target,
          condition: {
            kind: "all_of",
            of: [
              { kind: "not", of: { kind: "acting_for_user" } },
              { kind: "request_hour_in", from: 9, to: 18 },
            ],
          },
          obligations: [],
        })
      : rule,
  ),
});

/**
 * The rates tool reads only public data, yet the agent holds pii from the dossier tool and can
 * carry it into the rates tool's arguments: egress through a tool that never reaches pii itself.
 */
const transitLeak = irOf(
  {
    kind: "policies",
    rules: [
      ...NORTH_STAR_RULES,
      {
        effect: "permit",
        principalLabels: ["support"],
        actions: ["invokeTool"],
        resource: { tool: "fx-rates" },
        conditions: { dataClassIn: ["public"] },
      },
    ],
  },
  RATES_VOCABULARY,
);

const rolesBranchHoursCase = CORPUS.find(
  (entry) => entry.name === "roles, branch set and hours on every tool; duplicated labels",
);
if (rolesBranchHoursCase === undefined) {
  throw new Error("fixture");
}
/** Allowed in a set of target branches, not the user's own: no own-branch restriction. */
const rolesBranchHours = irOf(rolesBranchHoursCase.proposal, rolesBranchHoursCase.context);

/** Seven independent labels: 128 label sets, beyond what one lattice may hold. */
const MANY_LABELS = ["label_a", "label_b", "label_c", "label_d", "label_e", "label_f", "label_g"];
const manyLabelsContext: CompilerContext = { ...NORTH_STAR_CONTEXT, agentLabels: MANY_LABELS };
const manyLabels = irOf(
  {
    kind: "policies",
    rules: MANY_LABELS.map((label) => ({
      effect: "permit" as const,
      principalLabels: [label],
      actions: ["invokeTool" as const],
      resource: { anyTool: true as const },
    })),
  },
  manyLabelsContext,
);

const DOSSIER = "credit-dossier-read";
const TRANSFER = "transfer-funds";
const RATES_TOOL = "fx-rates";

const FIVE: readonly ProofProperty[] = [
  { kind: "forbidden_tool_unreachable", tool: TRANSFER },
  { kind: "requires_acting_for_user", tool: DOSSIER },
  { kind: "restricted_to_own_branch", tool: DOSSIER },
  { kind: "data_class_cannot_egress", dataClass: "banking_secrecy", sink: "external_network" },
  { kind: "no_privilege_escalation" },
];

// --- Helpers -----------------------------------------------------------------------------------

function reportOf(
  ir: SecurityPolicyIR,
  properties: readonly ProofProperty[],
  options?: unknown,
): ProofReport {
  const result = proveProperties(ir, properties, options);
  if (!result.ok) {
    throw new Error(`${result.code} ${result.path}`);
  }
  return result.report;
}

function statusOf(ir: SecurityPolicyIR, property: ProofProperty): PropertyProof {
  const proof = reportOf(ir, [property]).properties[0];
  if (proof === undefined) {
    throw new Error("no proof");
  }
  return proof;
}

function toolOf(ir: SecurityPolicyIR, resource: number): ToolDecl {
  const tool = ir.resources[resource];
  if (tool === undefined || tool.kind !== "tool") {
    throw new Error("not a tool");
  }
  return tool;
}

function channelOf(ir: SecurityPolicyIR, point: LatticePoint): FlowChannel {
  return point.channel.kind === "data"
    ? { kind: "data" }
    : { kind: "tool", tool: toolOf(ir, point.channel.resource).id };
}

/** The exact request a point names, re-derived from the open lattice; its decision must match. */
function reproduce(ir: SecurityPolicyIR, point: LatticePoint): IRRequest {
  const lattice = requestLattice(
    ir,
    channelOf(ir, point),
    point.action === "write" ? "write" : "read",
  );
  if (!lattice.ok) {
    throw new Error(lattice.reason);
  }
  const request = lattice.requests[point.request];
  if (request === undefined) {
    throw new Error("no such point");
  }
  expect(request.action).toBe(point.action);
  const decision = evaluateIR(ir, request);
  expect(decision.decision).toBe(point.decision);
  expect(decision.rules).toEqual(point.rules);
  // The abstract description agrees with the request.
  expect(point.actor.kind).toBe(request.actor === undefined ? "absent" : "present");
  if (point.actor.kind === "present" && request.actor !== undefined) {
    expect(point.actor.branch).toBe(
      request.actor.branch === request.facts.targetBranch ? "target" : "elsewhere",
    );
    for (const role of point.actor.roles) {
      const subject = ir.subjects[role];
      expect(subject?.kind).toBe("user_role");
      expect(request.actor.roles).toContain(subject?.id);
    }
  }
  expect(point.hour).toBe(request.facts.hour);
  expect(point.dataClass).toBe(request.facts.targetDataClass);
  for (const label of point.agentLabels) {
    const subject = ir.subjects[label];
    expect(subject?.kind).toBe("agent_label");
    expect(request.agentLabels).toContain(subject?.id);
  }
  return request;
}

function refuted(proof: PropertyProof): NonNullable<PropertyProof["counterexample"]> {
  expect(proof.status).toBe("refuted");
  if (proof.counterexample === undefined) {
    throw new Error("refuted without counterexample");
  }
  return proof.counterexample;
}

function resourceIndex(ir: SecurityPolicyIR, toolId: string): number {
  return ir.resources.findIndex((resource) => resource.kind === "tool" && resource.id === toolId);
}

/** Every vocabulary string of an IR; data classes are a closed enum and are not literals. */
function vocabularyOf(ir: SecurityPolicyIR): string[] {
  const words = new Set<string>();
  for (const subject of ir.subjects) {
    words.add(subject.id);
  }
  for (const branch of ir.branches) {
    words.add(branch.id);
  }
  for (const resource of ir.resources) {
    words.add(resource.id);
    if (resource.kind === "tool") {
      resource.arguments.forEach((argument) => words.add(argument.name));
      resource.endpoints.forEach((endpoint) => {
        words.add(endpoint.id);
        words.add(endpoint.host);
      });
      resource.effects.forEach((effect) => {
        words.add(effect.dataset);
        effect.columns.forEach((column) => words.add(column));
      });
    } else {
      resource.columns.forEach((column) => words.add(column.name));
    }
  }
  return [...words];
}

/** Every string value (not key) in a plain-data tree. */
function stringValues(input: unknown): string[] {
  if (typeof input === "string") {
    return [input];
  }
  if (Array.isArray(input)) {
    return input.flatMap((item: unknown) => stringValues(item));
  }
  if (typeof input === "object" && input !== null) {
    return Object.values(input as Record<string, unknown>).flatMap((item) => stringValues(item));
  }
  return [];
}

/** mulberry32: a deterministic generator, so no test depends on the environment. */
function seeded(seed: number): () => number {
  let state = seed;
  return () => {
    state = (state + 0x6d2b79f5) | 0;
    let t = state;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4_294_967_296;
  };
}

// --- Proven ------------------------------------------------------------------------------------

describe("proveProperties: proven on the north star", () => {
  it("the transfer tool is unreachable: no lattice point allows it", () => {
    const proof = statusOf(northStar, { kind: "forbidden_tool_unreachable", tool: TRANSFER });
    expect(proof).toEqual({
      property: { kind: "forbidden_tool_unreachable", tool: TRANSFER },
      status: "proven",
      checked: proof.checked,
    });
    expect(proof.checked).toBeGreaterThan(0);
  });

  it("the dossier tool always acts for a user", () => {
    expect(statusOf(northStar, { kind: "requires_acting_for_user", tool: DOSSIER }).status).toBe(
      "proven",
    );
  });

  it("the dossier tool is restricted to the user's own branch", () => {
    expect(statusOf(northStar, { kind: "restricted_to_own_branch", tool: DOSSIER }).status).toBe(
      "proven",
    );
  });

  it("banking secrecy cannot reach the agent or either network sink", () => {
    for (const sink of PROOF_SINKS) {
      expect(
        statusOf(northStar, {
          kind: "data_class_cannot_egress",
          dataClass: "banking_secrecy",
          sink,
        }).status,
        sink,
      ).toBe("proven");
    }
  });

  it("decisions are monotone in the principal's standing", () => {
    expect(statusOf(northStar, { kind: "no_privilege_escalation" }).status).toBe("proven");
  });

  it("the five-property certificate: all proven, assumptions stated, bound to the IR", () => {
    const report = reportOf(northStar, FIVE);
    expect(report.version).toBe("proof-v1");
    expect(report.method).toBe("exhaustive_lattice");
    expect(report.irId).toBe(contentId("ir", northStar));
    expect(report.budget).toBe(PROOF_BUDGET);
    expect(report.assumptions).toEqual([...PROOF_ASSUMPTIONS]);
    expect(report.assumptions).toContain("egress_withholds_external_for_restricted_handlers");
    expect(report.summary).toEqual({ proven: 5, refuted: 0, undecided: 0 });
    expect(report.properties.map((proof) => proof.property)).toEqual(FIVE);
    for (const proof of report.properties) {
      expect(proof.status).toBe("proven");
      expect(proof.counterexample).toBeUndefined();
      expect(proof.reason).toBeUndefined();
    }
    // Lattices are decided once per channel: the pair property reuses the pointwise work.
    const total = report.properties.reduce((sum, proof) => sum + proof.checked, 0);
    expect(total).toBeLessThan(PROOF_BUDGET / 100);
  });

  it("with an external bureau declared, a secrecy-handling tool still cannot egress externally", () => {
    for (const dataClass of ["banking_secrecy", "pii"] as const) {
      expect(
        statusOf(withBureau, {
          kind: "data_class_cannot_egress",
          dataClass,
          sink: "external_network",
        }).status,
        dataClass,
      ).toBe("proven");
    }
    expect(statusOf(withBureau, { kind: "no_privilege_escalation" }).status).toBe("proven");
  });

  it("a public tool for support agents is not an escalation, and the transfer tool stays closed", () => {
    expect(statusOf(rates, { kind: "no_privilege_escalation" }).status).toBe("proven");
    expect(statusOf(rates, { kind: "forbidden_tool_unreachable", tool: TRANSFER }).status).toBe(
      "proven",
    );
    expect(
      statusOf(rolesBranchHours, { kind: "requires_acting_for_user", tool: DOSSIER }).status,
    ).toBe("proven");
    expect(
      statusOf(dataLabelScopedDeny, { kind: "forbidden_tool_unreachable", tool: DOSSIER }).status,
    ).toBe("proven");
  });
});

// --- Refuted -----------------------------------------------------------------------------------

describe("proveProperties: refuted with a minimal, reproducible counterexample", () => {
  it("a permissive policy reaches the transfer tool", () => {
    const counterexample = refuted(
      statusOf(permissive, { kind: "forbidden_tool_unreachable", tool: TRANSFER }),
    );
    expect(counterexample.kind).toBe("request");
    if (counterexample.kind !== "request") {
      return;
    }
    const { point } = counterexample;
    expect(point.channel).toEqual({ kind: "tool", resource: resourceIndex(permissive, TRANSFER) });
    expect(point.action).toBe("invoke");
    expect(point.decision).toBe("allow");
    expect(point.rules).toEqual(
      permissive.rules.filter((r) => r.effect === "allow").map((r) => r.id),
    );
    // Minimal: the very first lattice point already refutes.
    expect(point.request).toBe(0);
    expect(point.agentLabels).toEqual([]);
    expect(point.actor).toEqual({ kind: "absent" });
    reproduce(permissive, point);
  });

  it("a permissive policy allows the dossier tool without a user", () => {
    const counterexample = refuted(
      statusOf(permissive, { kind: "requires_acting_for_user", tool: DOSSIER }),
    );
    if (counterexample.kind !== "request") {
      throw new Error(counterexample.kind);
    }
    expect(counterexample.point.actor).toEqual({ kind: "absent" });
    const request = reproduce(permissive, counterexample.point);
    expect(request.actor).toBeUndefined();
    expect(evaluateIR(permissive, request).decision).toBe("allow");
  });

  it("without an own-branch condition, a user from elsewhere is served", () => {
    const counterexample = refuted(
      statusOf(rolesBranchHours, { kind: "restricted_to_own_branch", tool: DOSSIER }),
    );
    if (counterexample.kind !== "request") {
      throw new Error(counterexample.kind);
    }
    const { point } = counterexample;
    expect(point.actor).toMatchObject({ kind: "present", branch: "elsewhere" });
    const request = reproduce(rolesBranchHours, point);
    expect(request.actor?.branch).not.toBe(request.facts.targetBranch);
    // The permissive policy refutes the same property with no user at all.
    const bare = refuted(statusOf(permissive, { kind: "restricted_to_own_branch", tool: DOSSIER }));
    expect(bare.kind === "request" && bare.point.actor.kind).toBe("absent");
  });

  it("without the secrecy forbid, banking secrecy reaches the agent through the dossier tool", () => {
    const counterexample = refuted(
      statusOf(noSecrecyForbid, {
        kind: "data_class_cannot_egress",
        dataClass: "banking_secrecy",
        sink: "agent_response",
      }),
    );
    if (counterexample.kind !== "flow") {
      throw new Error(counterexample.kind);
    }
    expect(counterexample.sink).toBe("agent_response");
    expect(counterexample.egress).toBeUndefined();
    expect(counterexample.point.channel).toEqual({
      kind: "tool",
      resource: resourceIndex(noSecrecyForbid, DOSSIER),
    });
    expect(counterexample.point.dataClass).toBe("banking_secrecy");
    expect(counterexample.point.decision).toBe("allow");
    reproduce(noSecrecyForbid, counterexample.point);
  });

  it("without the secrecy forbid, banking secrecy can leave through the external bureau", () => {
    const counterexample = refuted(
      statusOf(noSecrecyForbid, {
        kind: "data_class_cannot_egress",
        dataClass: "banking_secrecy",
        sink: "external_network",
      }),
    );
    if (counterexample.kind !== "flow") {
      throw new Error(counterexample.kind);
    }
    const dossier = resourceIndex(noSecrecyForbid, DOSSIER);
    expect(counterexample.egress?.resource).toBe(dossier);
    const endpoint = toolOf(noSecrecyForbid, dossier).endpoints[
      counterexample.egress?.endpoint ?? -1
    ];
    expect(endpoint?.zone).toBe("external");
    reproduce(noSecrecyForbid, counterexample.point);
  });

  it("a clean rates tool lets pii out to its external and loopback destinations", () => {
    const ratesTool = resourceIndex(rates, RATES_TOOL);
    for (const [sink, zone] of [
      ["external_network", "external"],
      ["internal_network", "loopback"],
    ] as const) {
      const counterexample = refuted(
        statusOf(rates, { kind: "data_class_cannot_egress", dataClass: "pii", sink }),
      );
      if (counterexample.kind !== "flow") {
        throw new Error(counterexample.kind);
      }
      // The rates tool itself delivers pii (it is declared first and reads every class but
      // secrecy), so the direct flow is reported: the delivering tool carries it out.
      expect(counterexample.point.channel).toEqual({ kind: "tool", resource: ratesTool });
      expect(counterexample.point.dataClass).toBe("pii");
      expect(counterexample.egress?.resource).toBe(ratesTool);
      expect(toolOf(rates, ratesTool).endpoints[counterexample.egress?.endpoint ?? -1]?.zone).toBe(
        zone,
      );
      reproduce(rates, counterexample.point);
    }
  });

  it("agent-mediated transit: a class the agent holds leaves through a tool that never reads it", () => {
    const counterexample = refuted(
      statusOf(transitLeak, {
        kind: "data_class_cannot_egress",
        dataClass: "pii",
        sink: "external_network",
      }),
    );
    if (counterexample.kind !== "flow") {
      throw new Error(counterexample.kind);
    }
    const ratesTool = resourceIndex(transitLeak, RATES_TOOL);
    expect(counterexample.point.channel).toEqual({
      kind: "tool",
      resource: resourceIndex(transitLeak, DOSSIER),
    });
    expect(counterexample.egress?.resource).toBe(ratesTool);
    expect(
      toolOf(transitLeak, ratesTool).endpoints[counterexample.egress?.endpoint ?? -1]?.zone,
    ).toBe("external");
    reproduce(transitLeak, counterexample.point);
    // The per-channel flow oracle cannot see this flow: pii never reaches the rates tool itself.
    const oracle = createFlowOracle(transitLeak);
    expect(
      oracle.flow({
        label: "pii",
        sink: "external_network",
        via: { kind: "tool", tool: RATES_TOOL },
      }),
    ).toEqual({
      decision: "deny",
      reason: "not_reachable",
    });
    expect(
      oracle.flow({ label: "pii", sink: "external_network", via: { kind: "tool", tool: DOSSIER } }),
    ).toEqual({
      decision: "deny",
      reason: "no_endpoint",
    });
    // Banking secrecy never reaches the agent here, so it cannot transit either.
    expect(
      statusOf(transitLeak, {
        kind: "data_class_cannot_egress",
        dataClass: "banking_secrecy",
        sink: "external_network",
      }).status,
    ).toBe("proven");
  });

  it("a deny bound to a label is escaped by shedding the label: refuted by a pair, on tools and on data", () => {
    const onTool = refuted(statusOf(labelScopedDeny, { kind: "no_privilege_escalation" }));
    if (onTool.kind !== "pair") {
      throw new Error(onTool.kind);
    }
    expect(onTool.weaker.decision).toBe("allow");
    expect(onTool.stronger.decision).toBe("deny");
    expect(onTool.weaker.channel).toEqual(onTool.stronger.channel);
    expect(onTool.weaker.hour).toBe(onTool.stronger.hour);
    expect(onTool.weaker.dataClass).toBe("banking_secrecy");
    expect(onTool.weaker.targetBranch).toEqual(onTool.stronger.targetBranch);
    expect(
      onTool.weaker.agentLabels.every((label) => onTool.stronger.agentLabels.includes(label)),
    ).toBe(true);
    expect(onTool.stronger.agentLabels.length).toBeGreaterThan(onTool.weaker.agentLabels.length);
    const weak = reproduce(labelScopedDeny, onTool.weaker);
    const strong = reproduce(labelScopedDeny, onTool.stronger);
    expect(weak.facts).toEqual(strong.facts);
    expect(weak.arguments).toEqual(strong.arguments);
    expect(weak.agentLabels.every((label) => strong.agentLabels.includes(label))).toBe(true);

    const onData = refuted(statusOf(dataLabelScopedDeny, { kind: "no_privilege_escalation" }));
    if (onData.kind !== "pair") {
      throw new Error(onData.kind);
    }
    expect(onData.weaker.channel).toEqual({ kind: "data" });
    expect(onData.weaker.action).toBe("read");
    expect(onData.weaker.dataClass).toBe("pii");
    reproduce(dataLabelScopedDeny, onData.weaker);
    reproduce(dataLabelScopedDeny, onData.stronger);
  });

  it("a write deny bound to a user role is escaped by lacking the role: refuted on the data write channel", () => {
    const counterexample = refuted(
      statusOf(writeRoleScopedDeny, { kind: "no_privilege_escalation" }),
    );
    if (counterexample.kind !== "pair") {
      throw new Error(counterexample.kind);
    }
    expect(counterexample.weaker.channel).toEqual({ kind: "data" });
    expect(counterexample.weaker.action).toBe("write");
    expect(counterexample.stronger.action).toBe("write");
    expect(counterexample.weaker.dataClass).toBe("pii");
    expect(counterexample.stronger.actor.kind).toBe("present");
    if (counterexample.stronger.actor.kind === "present") {
      expect(counterexample.stronger.actor.roles.length).toBeGreaterThan(0);
    }
    const weak = reproduce(writeRoleScopedDeny, counterexample.weaker);
    const strong = reproduce(writeRoleScopedDeny, counterexample.stronger);
    expect(weak.action).toBe("write");
    expect(evaluateIR(writeRoleScopedDeny, weak).decision).toBe("allow");
    expect(evaluateIR(writeRoleScopedDeny, strong).decision).toBe("deny");
    // The read channel alone would have proven it: the write channel is what sees the rule.
    const readOnly = requestLattice(writeRoleScopedDeny, { kind: "data" });
    expect(
      readOnly.ok &&
        readOnly.requests.every((r) => evaluateIR(writeRoleScopedDeny, r).decision === "deny"),
    ).toBe(true);
  });

  it("an allow that requires the absence of a user is an escalation: hiding the user gains access", () => {
    const counterexample = refuted(statusOf(notActingForUser, { kind: "no_privilege_escalation" }));
    if (counterexample.kind !== "pair") {
      throw new Error(counterexample.kind);
    }
    expect(counterexample.weaker.actor).toEqual({ kind: "absent" });
    expect(counterexample.stronger.actor.kind).toBe("present");
    expect(counterexample.weaker.agentLabels).toEqual(counterexample.stronger.agentLabels);
    const weak = reproduce(notActingForUser, counterexample.weaker);
    const strong = reproduce(notActingForUser, counterexample.stronger);
    expect(weak.actor).toBeUndefined();
    expect(strong.actor).toBeDefined();
    // The same IR keeps the pointwise properties honest: the tool is reachable without a user.
    expect(
      statusOf(notActingForUser, { kind: "requires_acting_for_user", tool: DOSSIER }).status,
    ).toBe("refuted");
  });
});

// --- Boundaries --------------------------------------------------------------------------------

describe("proveProperties: fail-closed boundaries", () => {
  it("an exhausted budget is undecided, never proven, and a tight budget never contradicts the full one", () => {
    const starved = reportOf(northStar, FIVE, { budget: 1 });
    expect(starved.budget).toBe(1);
    expect(starved.summary).toEqual({ proven: 0, refuted: 0, undecided: 5 });
    for (const proof of starved.properties) {
      expect(proof.status).toBe("undecided");
      expect(proof.reason).toBe("budget_exhausted");
      expect(proof.counterexample).toBeUndefined();
    }
    expect(starved.properties.reduce((sum, proof) => sum + proof.checked, 0)).toBeLessThanOrEqual(
      1,
    );
    const full = reportOf(labelScopedDeny, FIVE);
    for (const budget of [10, 100, 1_000, 5_000]) {
      const tight = reportOf(labelScopedDeny, FIVE, { budget });
      tight.properties.forEach((proof, index) => {
        if (proof.status !== "undecided") {
          expect(proof.status, `budget ${String(budget)} property ${String(index)}`).toBe(
            full.properties[index]?.status,
          );
        }
      });
    }
    // The budget can run out inside the pair proof itself, after the lattices are decided.
    const alone = statusOf(northStar, { kind: "no_privilege_escalation" });
    expect(alone.status).toBe("proven");
    const short = reportOf(northStar, [{ kind: "no_privilege_escalation" }], {
      budget: alone.checked - 1,
    }).properties[0];
    expect(short?.status).toBe("undecided");
    expect(short?.reason).toBe("budget_exhausted");
    expect(short?.checked).toBe(alone.checked - 1);
    const exact = reportOf(northStar, [{ kind: "no_privilege_escalation" }], {
      budget: alone.checked,
    }).properties[0];
    expect(exact?.status).toBe("proven");
  });

  it("an oversized abstraction is undecided for every property, never proven", () => {
    const lattice = requestLattice(manyLabels, { kind: "tool", tool: DOSSIER });
    expect(lattice).toEqual({ ok: false, reason: "abstraction_too_large" });
    const report = reportOf(manyLabels, [
      ...FIVE,
      { kind: "data_class_cannot_egress", dataClass: "pii", sink: "agent_response" },
    ]);
    expect(report.summary).toEqual({ proven: 0, refuted: 0, undecided: 6 });
    for (const proof of report.properties) {
      expect(proof.reason).toBe("abstraction_too_large");
      expect(proof.checked).toBe(0);
    }
  });

  it("refuses an invalid IR without throwing", () => {
    for (const ir of [
      undefined,
      null,
      "ir",
      {},
      { ...northStar, version: "ir-v2" },
      new Proxy(
        {},
        {
          ownKeys: () => {
            throw new Error("trap");
          },
        },
      ),
    ]) {
      const result = proveProperties(ir, FIVE);
      expect(result.ok).toBe(false);
      if (!result.ok) {
        expect(result.code).toBe("invalid_ir");
        expect(result.path.startsWith("ir")).toBe(true);
      }
    }
    const rewired = proveProperties({ ...northStar, version: "ir-v2" }, FIVE);
    expect(rewired).toEqual({ ok: false, code: "invalid_ir", path: "ir.version" });
  });

  it("refuses invalid properties and options with value-free paths", () => {
    const cases: readonly [unknown, string, string][] = [
      [undefined, "invalid_properties", "properties"],
      [{}, "invalid_properties", "properties"],
      [[], "invalid_properties", "properties"],
      [[{ kind: "unknown_property" }], "invalid_properties", "properties.0.kind"],
      [[{ kind: "no_privilege_escalation", extra: 1 }], "invalid_properties", "properties.0.[key]"],
      [[{ kind: "forbidden_tool_unreachable" }], "invalid_properties", "properties.0.tool"],
      [
        [{ kind: "forbidden_tool_unreachable", tool: "" }],
        "invalid_properties",
        "properties.0.tool",
      ],
      [
        [{ kind: "forbidden_tool_unreachable", tool: "evil‮Tool" }],
        "invalid_properties",
        "properties.0.tool",
      ],
      [
        [{ kind: "data_class_cannot_egress", dataClass: "secret", sink: "external_network" }],
        "invalid_properties",
        "properties.0.dataClass",
      ],
      [
        [{ kind: "data_class_cannot_egress", dataClass: "pii", sink: "audit_log" }],
        "invalid_properties",
        "properties.0.sink",
      ],
      [
        [FIVE[4], { kind: "forbidden_tool_unreachable", tool: RATES_TOOL }],
        "unknown_reference",
        "properties.1.tool",
      ],
      [
        Array.from({ length: MAX_PROPERTIES + 1 }, () => FIVE[4]),
        "invalid_properties",
        "properties",
      ],
    ];
    for (const [properties, code, path] of cases) {
      expect(
        proveProperties(northStar, properties),
        properties === undefined ? "undefined" : JSON.stringify(properties).slice(0, 80),
      ).toEqual({ ok: false, code, path });
    }
    // A class the IR does not declare is an unknown reference, not a lattice question (lift
    // declares every class; a hand-written IR may declare fewer).
    const fewerClasses = canonical({
      ...dataLabelScopedDeny,
      dataClasses: dataLabelScopedDeny.dataClasses.filter(
        (entry) => entry.id !== "banking_secrecy",
      ),
    });
    expect(
      proveProperties(fewerClasses, [
        { kind: "data_class_cannot_egress", dataClass: "banking_secrecy", sink: "agent_response" },
      ]),
    ).toEqual({ ok: false, code: "unknown_reference", path: "properties.0.dataClass" });
    expect(
      proveProperties(fewerClasses, [
        { kind: "data_class_cannot_egress", dataClass: "pii", sink: "agent_response" },
      ]).ok,
    ).toBe(true);
    for (const [options, path] of [
      [{ budget: 0 }, "options.budget"],
      [{ budget: 1.5 }, "options.budget"],
      [{ budget: PROOF_BUDGET + 1 }, "options.budget"],
      [{ extra: 1 }, "options.[key]"],
      [null, "options"],
      ["fast", "options"],
    ] as const) {
      expect(proveProperties(northStar, FIVE, options)).toEqual({
        ok: false,
        code: "invalid_options",
        path,
      });
    }
  });

  it("is deterministic and frozen", () => {
    const first = reportOf(labelScopedDeny, FIVE);
    const text = canonicalJson(first);
    for (let round = 0; round < 10; round += 1) {
      expect(canonicalJson(reportOf(labelScopedDeny, FIVE))).toBe(text);
    }
    expect(Object.isFrozen(first)).toBe(true);
    expect(Object.isFrozen(first.properties)).toBe(true);
    expect(Object.isFrozen(first.properties[4]?.counterexample)).toBe(true);
    expect(JSON.parse(JSON.stringify(first))).toEqual(first);
  });

  it("carries no vocabulary literal: only schema indices, lattice coordinates and rule addresses", () => {
    const refutations: readonly [SecurityPolicyIR, readonly ProofProperty[]][] = [
      [permissive, FIVE],
      [labelScopedDeny, FIVE],
      [notActingForUser, FIVE],
      [noSecrecyForbid, FIVE],
      [
        rates,
        [
          ...FIVE,
          { kind: "data_class_cannot_egress", dataClass: "pii", sink: "external_network" },
          { kind: "data_class_cannot_egress", dataClass: "pii", sink: "internal_network" },
        ],
      ],
      [
        transitLeak,
        [{ kind: "data_class_cannot_egress", dataClass: "pii", sink: "external_network" }],
      ],
      [rolesBranchHours, FIVE],
      [dataLabelScopedDeny, [{ kind: "no_privilege_escalation" }]],
      [writeRoleScopedDeny, [{ kind: "no_privilege_escalation" }]],
    ];
    let refutedCount = 0;
    for (const [ir, properties] of refutations) {
      const report = reportOf(ir, properties);
      refutedCount += report.summary.refuted;
      // Property inputs name tools; strip them so the check targets what the prover wrote. Keys
      // are schema (`branch`, `tool`); only string values could carry a literal.
      const values = stringValues(
        report.properties.map((proof) => ({
          status: proof.status,
          checked: proof.checked,
          counterexample: proof.counterexample,
          reason: proof.reason,
        })),
      );
      for (const word of vocabularyOf(ir)) {
        expect(
          values.some((value) => value.includes(word)),
          `${word} in ${JSON.stringify(values)}`,
        ).toBe(false);
      }
    }
    expect(refutedCount).toBeGreaterThanOrEqual(14);
  });

  it("never contradicts the flow oracle where the oracle sees a flow", () => {
    for (const ir of [
      northStar,
      withBureau,
      rates,
      noSecrecyForbid,
      transitLeak,
      dataLabelScopedDeny,
    ]) {
      const oracle = createFlowOracle(ir);
      const channels: FlowChannel[] = [
        { kind: "data" },
        ...ir.resources
          .filter((resource): resource is ToolDecl => resource.kind === "tool")
          .map((tool): FlowChannel => ({ kind: "tool", tool: tool.id })),
      ];
      for (const label of DATA_CLASSES) {
        for (const sink of PROOF_SINKS) {
          const seen = channels.some(
            (via) => oracle.flow({ label, sink, via }).decision === "allow",
          );
          if (seen) {
            expect(
              statusOf(ir, { kind: "data_class_cannot_egress", dataClass: label, sink }).status,
              `${label} → ${sink}`,
            ).toBe("refuted");
          }
        }
      }
    }
  });

  it("the write lattice is complete for random real write requests (seeded)", () => {
    const random = seeded(0x1234abcd);
    const pick = <T>(items: readonly T[]): T => {
      const item = items[Math.floor(random() * items.length)];
      if (item === undefined) {
        throw new Error("empty");
      }
      return item;
    };
    const subset = <T>(items: readonly T[]): T[] => items.filter(() => random() < 0.5);
    const dataResources = CORPUS.find((entry) => entry.name === "data resources");
    if (dataResources === undefined) {
      throw new Error("fixture");
    }
    let checked = 0;
    for (const ir of [
      writeRoleScopedDeny,
      dataLabelScopedDeny,
      irOf(dataResources.proposal, dataResources.context),
    ]) {
      const lattice = requestLattice(ir, { kind: "data" }, "write");
      if (!lattice.ok) {
        throw new Error(lattice.reason);
      }
      expect(lattice.requests.every((request) => request.action === "write")).toBe(true);
      const vector = (request: IRRequest): string =>
        ir.rules.map((rule) => (ruleApplies(rule, request) ? "1" : "0")).join("");
      const covered = new Set(lattice.requests.map(vector));
      const labels = ir.subjects.filter((s) => s.kind === "agent_label").map((s) => s.id);
      const roles = ir.subjects.filter((s) => s.kind === "user_role").map((s) => s.id);
      const branches = [...ir.branches.map((branch) => branch.id), "elsewhere", "nowhere"];
      for (let i = 0; i < 400; i += 1) {
        const actorBranch = pick(branches);
        const request: IRRequest = {
          agentLabels: subset(labels),
          ...(random() < 0.2 ? {} : { actor: { roles: subset(roles), branch: actorBranch } }),
          action: "write",
          target: { kind: "data" },
          facts: {
            targetBranch: random() < 0.5 ? actorBranch : pick(branches),
            targetDataClass: pick(DATA_CLASSES),
            hour: Math.floor(random() * 24),
          },
          arguments: {},
        };
        checked += 1;
        expect(covered.has(vector(request))).toBe(true);
      }
    }
    expect(checked).toBe(1_200);
  });

  it("agrees with random real requests (seeded): a found violation is refuted, a proof has no violation", () => {
    const random = seeded(0x2545f491);
    const pick = <T>(items: readonly T[]): T => {
      const item = items[Math.floor(random() * items.length)];
      if (item === undefined) {
        throw new Error("empty");
      }
      return item;
    };
    const subset = <T>(items: readonly T[]): T[] => items.filter(() => random() < 0.5);
    for (const ir of [
      northStar,
      labelScopedDeny,
      notActingForUser,
      rates,
      dataLabelScopedDeny,
      writeRoleScopedDeny,
    ]) {
      const labels = ir.subjects.filter((s) => s.kind === "agent_label").map((s) => s.id);
      const roles = ir.subjects.filter((s) => s.kind === "user_role").map((s) => s.id);
      const branches = [...ir.branches.map((branch) => branch.id), "elsewhere"];
      const tools = ir.resources.filter((r): r is ToolDecl => r.kind === "tool");
      let violation = false;
      for (let i = 0; i < 1_500; i += 1) {
        const tool = random() < 0.3 ? undefined : pick(tools);
        const dataAction = random() < 0.5 ? ("read" as const) : ("write" as const);
        const targetBranch = pick(branches);
        const weakLabels = subset(labels);
        const weakRoles = subset(roles);
        const hasActor = random() < 0.7;
        const actorBranch = random() < 0.5 ? targetBranch : pick(branches);
        const base = {
          action: tool === undefined ? dataAction : ("invoke" as const),
          target:
            tool === undefined
              ? ({ kind: "data" } as const)
              : ({ kind: "tool", tool: tool.id } as const),
          facts: {
            targetBranch,
            targetDataClass: pick(DATA_CLASSES),
            hour: Math.floor(random() * 24),
          },
          arguments: Object.fromEntries(
            (tool?.arguments ?? [])
              .filter((argument) => argument.required || random() < 0.7)
              .map((argument) => [
                argument.name,
                argument.type === "long" ? pick([0, 500, 1_000, 1_000_000]) : "c-001",
              ]),
          ),
        };
        const weaker: IRRequest = {
          ...base,
          agentLabels: weakLabels,
          ...(hasActor ? { actor: { roles: weakRoles, branch: actorBranch } } : {}),
        };
        const stronger: IRRequest = {
          ...base,
          agentLabels: [...new Set([...weakLabels, ...subset(labels)])],
          actor: {
            roles: [...new Set([...weakRoles, ...subset(roles)])],
            branch:
              hasActor && actorBranch === targetBranch
                ? targetBranch
                : random() < 0.5
                  ? targetBranch
                  : actorBranch,
          },
        };
        if (
          evaluateIR(ir, weaker).decision === "allow" &&
          evaluateIR(ir, stronger).decision === "deny"
        ) {
          violation = true;
        }
      }
      const status = statusOf(ir, { kind: "no_privilege_escalation" }).status;
      if (violation) {
        expect(status, "random violation found").toBe("refuted");
      }
      if (status === "proven") {
        expect(violation).toBe(false);
      }
    }
    // Pointwise: a proven unreachable tool is denied on random real requests too.
    for (let i = 0; i < 500; i += 1) {
      const request: IRRequest = {
        agentLabels: subset(["credit_officer", "support"]),
        ...(random() < 0.5
          ? {
              actor: { roles: subset(["credit_officer"]), branch: pick(["almaty", "astana", "x"]) },
            }
          : {}),
        action: "invoke",
        target: { kind: "tool", tool: TRANSFER },
        facts: {
          targetBranch: pick(["almaty", "astana", "x"]),
          targetDataClass: pick(DATA_CLASSES),
          hour: Math.floor(random() * 24),
        },
        arguments: {},
      };
      expect(evaluateIR(northStar, request).decision).toBe("deny");
    }
  });
});
