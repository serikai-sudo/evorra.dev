import { createPolicyCompiler } from "@mcpshield/policy-compiler";
import { createPolicyEngine, type PolicyEngine } from "@mcpshield/policy-engine";
import { beforeAll, describe, expect, it } from "vitest";

import { liftToIR } from "./lift";
import { cedarLowering } from "./lower-cedar";
import { evaluateIR } from "./semantics";
import {
  CORPUS,
  NORTH_STAR_CONTEXT,
  requestMatrix,
  scriptedModel,
  type EquivalenceCase,
} from "./test-support";
import type { CedarBundle, LoweringTrace, SecurityPolicyIR } from "./types";
import { mergedArgumentSpec } from "./validate";

/**
 * Golden equivalence of cedarLowering against policy-compiler's render.ts, three ways:
 * 1. bytes: lowered bundle === compiled bundle (keys, key order, texts, schema);
 * 2. behaviour: both bundles validate alike and decide a request matrix alike in the engine;
 * 3. semantics: the engine's decisions on the lowered bundle equal the IR's own reference
 *    semantics (evaluateIR), which no backend code shares.
 */

const CONTEXTS_PER_TARGET = 24;

let engine: PolicyEngine;

beforeAll(async () => {
  engine = await createPolicyEngine();
});

type Prepared = {
  readonly ir: SecurityPolicyIR;
  readonly lowered: CedarBundle;
  readonly trace: LoweringTrace;
  readonly compiled: CedarBundle;
};

async function prepare(entry: EquivalenceCase): Promise<Prepared> {
  const compiled = await createPolicyCompiler(scriptedModel(entry.proposal)).compile(
    "golden equivalence",
    entry.context,
  );
  if (compiled.status !== "compiled") {
    throw new Error(`compiler: ${compiled.status}`);
  }
  const lifted = liftToIR(entry.proposal, entry.context);
  if (!lifted.ok) {
    throw new Error(`lift: ${lifted.code}`);
  }
  const lowered = cedarLowering.lower(lifted.ir);
  if (!lowered.ok) {
    throw new Error(`lowering: ${lowered.code}`);
  }
  return {
    ir: lifted.ir,
    lowered: lowered.output,
    trace: lowered.trace,
    compiled: { policies: compiled.policies, schema: compiled.schema },
  };
}

type MatrixOutcome = {
  readonly requests: number;
  readonly allows: number;
  readonly denies: number;
};

/** Runs the matrix; returns counts, throws on the first disagreement. */
function runMatrix(
  entry: EquivalenceCase,
  prepared: Prepared,
  lowered: CedarBundle = prepared.lowered,
): MatrixOutcome {
  const policyOf = new Map(prepared.trace.map(({ ruleId, artifacts }) => [ruleId, artifacts]));
  const requests = requestMatrix(
    entry.context,
    mergedArgumentSpec(prepared.ir.resources),
    entry.proposal,
    CONTEXTS_PER_TARGET,
  );
  let allows = 0;
  for (const request of requests) {
    const fromLowered = engine.authorize(request.authz, { ...lowered, entities: request.entities });
    const fromCompiler = engine.authorize(request.authz, {
      ...prepared.compiled,
      entities: request.entities,
    });
    const reference = evaluateIR(prepared.ir, request.ir);
    const expectedReasons = [
      ...new Set(reference.rules.flatMap((ruleId) => policyOf.get(ruleId) ?? [])),
    ].sort();
    const agree =
      fromLowered.errors.length === 0 &&
      fromLowered.decision === fromCompiler.decision &&
      JSON.stringify(fromLowered.reasons) === JSON.stringify(fromCompiler.reasons) &&
      fromLowered.decision === reference.decision &&
      JSON.stringify([...fromLowered.reasons].sort()) === JSON.stringify(expectedReasons);
    if (!agree) {
      throw new Error(
        `disagreement on ${JSON.stringify(request.ir)}: lowered=${JSON.stringify(fromLowered)} ` +
          `compiled=${fromCompiler.decision} ir=${JSON.stringify(reference)}`,
      );
    }
    if (fromLowered.decision === "allow") {
      allows += 1;
    }
  }
  return { requests: requests.length, allows, denies: requests.length - allows };
}

describe("golden equivalence: cedarLowering(liftToIR(p)) vs policy-compiler", () => {
  const totals: { name: string; outcome: MatrixOutcome }[] = [];

  for (const entry of CORPUS) {
    it(
      `${entry.name}: byte-identical, engine-equivalent, IR-equivalent`,
      { timeout: 120_000 },
      async () => {
        const prepared = await prepare(entry);
        // 1. Bytes, including key order.
        expect(JSON.stringify(prepared.lowered)).toBe(JSON.stringify(prepared.compiled));
        // 2. Static validation alike.
        const fromLowered = engine.validate(prepared.lowered);
        const fromCompiler = engine.validate(prepared.compiled);
        expect(fromLowered.valid).toBe(true);
        expect(fromLowered).toEqual(fromCompiler);
        // 2-3. Decisions alike on the matrix, and equal to the IR's reference semantics.
        const outcome = runMatrix(entry, prepared);
        expect(outcome.requests).toBeGreaterThan(50);
        expect(outcome.allows).toBeGreaterThan(0);
        expect(outcome.denies).toBeGreaterThan(0);
        totals.push({ name: entry.name, outcome });
      },
    );
  }

  it("reports the matrix size", () => {
    const requests = totals.reduce((sum, { outcome }) => sum + outcome.requests, 0);
    process.stdout.write(
      `equivalence matrix: ${String(totals.length)} cases, ${String(requests)} requests, ` +
        `${String(requests * 2)} engine decisions + ${String(requests)} IR decisions\n`,
    );
    expect(totals).toHaveLength(CORPUS.length);
  });

  it(
    "the matrix has teeth: an off-by-one hour bound in the lowering is caught",
    { timeout: 120_000 },
    async () => {
      const [northStar] = CORPUS;
      if (northStar === undefined) {
        throw new Error("corpus is empty");
      }
      const prepared = await prepare(northStar);
      const mutated: CedarBundle = {
        schema: prepared.lowered.schema,
        policies: Object.fromEntries(
          Object.entries(prepared.lowered.policies).map(([id, text]) => [
            id,
            text.replace("context.hour < 18", "context.hour <= 18"),
          ]),
        ),
      };
      expect(engine.validate(mutated).valid).toBe(true);
      expect(() => runMatrix(northStar, prepared, mutated)).toThrow(/disagreement/);
    },
  );

  it("the named north-star decisions hold under the lowered bundle", async () => {
    const [northStar] = CORPUS;
    if (northStar === undefined) {
      throw new Error("corpus is empty");
    }
    const { lowered } = await prepare(northStar);
    const decide = (overrides: {
      hour?: number;
      branch?: string;
      onBehalf?: boolean;
      dataClass?: "pii" | "banking_secrecy";
    }) =>
      engine.authorize(
        {
          principal: { type: "Agent", id: "credit-bot" },
          action: "invokeTool",
          resource: { type: "Tool", id: "credit-dossier-read" },
          context: {
            ...(overrides.onBehalf === false
              ? {}
              : { onBehalfOf: { type: "User", id: "aigerim" } }),
            branch: overrides.branch ?? "almaty",
            hour: overrides.hour ?? 10,
            dataClass: overrides.dataClass ?? "pii",
            arguments: { clientId: "c-001" },
          },
        },
        {
          ...lowered,
          entities: [
            { uid: { type: "Agent", id: "credit-bot" }, attrs: { labels: ["credit_officer"] } },
            {
              uid: { type: "User", id: "aigerim" },
              attrs: { roles: ["credit_officer"], branch: "almaty" },
            },
            {
              uid: { type: "Tool", id: "credit-dossier-read" },
              attrs: { server: "core", sensitivity: "high" },
            },
          ],
        },
      ).decision;
    expect(decide({})).toBe("allow");
    expect(decide({ hour: 18 })).toBe("deny");
    expect(decide({ branch: "astana" })).toBe("deny");
    expect(decide({ onBehalf: false })).toBe("deny");
    expect(decide({ dataClass: "banking_secrecy" })).toBe("deny");
  });
});

describe("rejection parity with policy-compiler", () => {
  const context = NORTH_STAR_CONTEXT;

  const cases: { name: string; proposal: unknown }[] = [
    {
      name: "tool outside the vocabulary",
      proposal: {
        kind: "policies",
        rules: [{ effect: "permit", actions: ["invokeTool"], resource: { tool: "wire-out" } }],
      },
    },
    {
      name: "action that does not apply to the resource",
      proposal: {
        kind: "policies",
        rules: [{ effect: "forbid", actions: ["readData"], resource: { anyTool: true } }],
      },
    },
    {
      name: "empty hour window",
      proposal: {
        kind: "policies",
        rules: [
          {
            effect: "permit",
            actions: ["invokeTool"],
            resource: { anyTool: true },
            conditions: { hourRange: { from: 18, to: 9 } },
          },
        ],
      },
    },
    {
      name: "contradictory argument constraints",
      proposal: {
        kind: "policies",
        rules: [
          {
            effect: "forbid",
            actions: ["invokeTool"],
            resource: { tool: "transfer-funds" },
            conditions: {
              argumentConstraints: [
                { name: "amount", op: "gte", value: 10 },
                { name: "amount", op: "lte", value: 5 },
              ],
            },
          },
        ],
      },
    },
    { name: "malformed proposal", proposal: { kind: "policies", rules: [{ effect: "maybe" }] } },
    { name: "clarification", proposal: { kind: "clarification", questions: ["Which branch?"] } },
  ];

  for (const { name, proposal } of cases) {
    it(`${name}: both refuse`, async () => {
      const compiled = await createPolicyCompiler(scriptedModel(proposal)).compile(
        "parity",
        context,
      );
      const lifted = liftToIR(proposal, context);
      expect(compiled.status).not.toBe("compiled");
      expect(lifted.ok).toBe(false);
      if (compiled.status === "rejected" && !lifted.ok) {
        const codes = compiled.errors.map((error) => error.code).sort();
        const expected = codes[0] === "invalid_proposal" ? "invalid_proposal" : codes[0];
        expect(lifted.code).toBe(expected);
      }
      if (compiled.status === "needs_clarification" && !lifted.ok) {
        expect(lifted.code).toBe("not_policies");
      }
    });
  }
});
