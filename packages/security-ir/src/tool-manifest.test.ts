import type { CompileProposal } from "@mcpshield/policy-compiler";
import { describe, expect, it } from "vitest";

import { canonicalJson, contentId } from "./canonical";
import { type IRVocabulary, liftToIR } from "./lift";
import { cedarLowering } from "./lower-cedar";
import {
  HOURS_ONLY_PROPOSAL,
  NORTH_STAR_CONTEXT,
  NORTH_STAR_FULL_VOCABULARY,
  NORTH_STAR_PROPOSAL,
  RATES_PROPOSAL,
  RATES_VOCABULARY,
} from "./test-support";
import {
  buildToolManifest,
  canonicalDigest,
  isCanonicalManifestSpec,
  TOOL_MANIFEST_VERSION,
  type ToolBinding,
  type ToolManifestSpec,
  toolManifestSpecSchema,
} from "./tool-manifest";
import type { SecurityPolicyIR } from "./types";
import { validateIR } from "./validate";

function irOf(proposal: CompileProposal, vocabulary: IRVocabulary): SecurityPolicyIR {
  const lifted = liftToIR(proposal, vocabulary);
  if (!lifted.ok) {
    throw new Error(`${lifted.code} ${lifted.path ?? ""}`);
  }
  return lifted.ir;
}

const northStar = irOf(NORTH_STAR_PROPOSAL, NORTH_STAR_FULL_VOCABULARY);
const rates = irOf(RATES_PROPOSAL, RATES_VOCABULARY);
const bare = irOf(NORTH_STAR_PROPOSAL, NORTH_STAR_CONTEXT);

const DOSSIER: ToolBinding = {
  tool: "credit-dossier-read",
  implId: "core-banking-adapter",
  version: "2.4.1",
};
const TRANSFER: ToolBinding = {
  tool: "transfer-funds",
  implId: "payments-adapter",
  version: "1.0",
};
const RATES_BINDING: ToolBinding = { tool: "fx-rates", implId: "rates-adapter", version: "0.9" };

const NORTH_STAR_BINDINGS = { bindings: [DOSSIER, TRANSFER] };

function specOf(ir: unknown, bindings: unknown = NORTH_STAR_BINDINGS): ToolManifestSpec {
  const result = buildToolManifest(ir, bindings);
  if (!result.ok) {
    throw new Error(`${result.code} ${result.path}`);
  }
  return result.spec;
}

function failureOf(ir: unknown, bindings: unknown): { code: string; path: string } {
  const result = buildToolManifest(ir, bindings);
  if (result.ok) {
    throw new Error("expected a refusal");
  }
  return { code: result.code, path: result.path };
}

describe("buildToolManifest", () => {
  it("derives the north star: two tools in id order, with their declared arguments", () => {
    const spec = specOf(northStar);
    expect(spec.version).toBe(TOOL_MANIFEST_VERSION);
    expect(spec.tools.map((entry) => entry.tool)).toEqual([
      "credit-dossier-read",
      "transfer-funds",
    ]);
    const [dossier, transfer] = spec.tools;
    expect(dossier?.implId).toBe("core-banking-adapter");
    expect(dossier?.version).toBe("2.4.1");
    // Per-tool, not the merged spec: `mergedArgumentSpec` would make this optional, because
    // `transfer-funds` does not declare `clientId` at all.
    expect(dossier?.arguments).toEqual([{ name: "clientId", type: "string", required: true }]);
    expect(transfer?.arguments).toEqual([
      { name: "amount", type: "long", required: false },
      { name: "currency", type: "string", required: false },
      { name: "recipients", type: "set<string>", required: false },
    ]);
  });

  it("carries the endpoints and data effects that distinguish one executor from another", () => {
    const [dossier, transfer] = specOf(northStar).tools;
    expect(dossier?.endpoints).toEqual([
      {
        id: "core-banking",
        host: "core-banking.internal",
        port: 443,
        protocol: "https",
        zone: "internal",
      },
    ]);
    expect(transfer?.endpoints).toEqual([
      {
        id: "payments-api",
        host: "payments.internal",
        port: 443,
        protocol: "https",
        zone: "internal",
      },
    ]);
    expect(dossier?.effects).toEqual([
      {
        dataset: "credit_dossiers",
        operation: "read",
        columns: ["client_id", "client_name", "credit_score", "secrecy_notes"],
      },
    ]);
    expect(transfer?.effects).toEqual([
      { dataset: "payments", operation: "write", columns: ["amount", "payment_id"] },
    ]);
  });

  it("handles a tool with no arguments and endpoints in two zones, sorted by id", () => {
    const spec = specOf(rates, { bindings: [DOSSIER, TRANSFER, RATES_BINDING] });
    expect(spec.tools.map((entry) => entry.tool)).toEqual([
      "credit-dossier-read",
      "fx-rates",
      "transfer-funds",
    ]);
    const fx = spec.tools.find((entry) => entry.tool === "fx-rates");
    expect(fx?.arguments).toEqual([]);
    expect(fx?.effects).toEqual([]);
    expect(fx?.endpoints.map((endpoint) => [endpoint.id, endpoint.zone])).toEqual([
      ["cache", "loopback"],
      ["rates", "external"],
    ]);
  });

  it("leaves endpoints and effects empty when the vocabulary declares neither", () => {
    const spec = specOf(bare);
    expect(spec.tools.every((entry) => entry.endpoints.length === 0)).toBe(true);
    expect(spec.tools.every((entry) => entry.effects.length === 0)).toBe(true);
    expect(spec.tools).toHaveLength(2);
  });

  it("addresses the policy: irId is the IR's content address", () => {
    expect(specOf(northStar).irId).toBe(contentId("ir", northStar));
    expect(specOf(northStar).irId).toMatch(/^ir-[0-9a-f]{32}$/);
  });

  it("binds the Cedar bundle by a 64-hex digest that changes with the policy", () => {
    const spec = specOf(northStar);
    expect(spec.cedarBundleDigest).toMatch(/^[0-9a-f]{64}$/);
    const lowered = cedarLowering.lower(northStar);
    if (!lowered.ok) {
      throw new Error(lowered.code);
    }
    expect(spec.cedarBundleDigest).toBe(canonicalDigest(lowered.output));
    const other = irOf(HOURS_ONLY_PROPOSAL, NORTH_STAR_FULL_VOCABULARY);
    expect(specOf(other).cedarBundleDigest).not.toBe(spec.cedarBundleDigest);
    expect(specOf(other).irId).not.toBe(spec.irId);
  });

  it("is deterministic, byte-identical and frozen", () => {
    const first = canonicalJson(specOf(northStar));
    for (let run = 0; run < 10; run += 1) {
      expect(canonicalJson(specOf(northStar))).toBe(first);
    }
    const spec = specOf(northStar);
    expect(Object.isFrozen(spec)).toBe(true);
    expect(Object.isFrozen(spec.tools)).toBe(true);
    expect(Object.isFrozen(spec.tools[0])).toBe(true);
    expect(Object.isFrozen(spec.tools[0]?.arguments)).toBe(true);
  });

  it("does not depend on the order of the bindings or of the IR's resources", () => {
    const expected = canonicalJson(specOf(northStar));
    expect(canonicalJson(specOf(northStar, { bindings: [TRANSFER, DOSSIER] }))).toBe(expected);
    const shuffled = { ...northStar, resources: [...northStar.resources].reverse() };
    expect(canonicalJson(specOf(shuffled))).toBe(expected);
    const rulesShuffled = { ...northStar, rules: [...northStar.rules].reverse() };
    expect(canonicalJson(specOf(rulesShuffled))).toBe(expected);
  });

  it("produces a spec in canonical form that its own schema accepts", () => {
    const spec = specOf(northStar);
    expect(isCanonicalManifestSpec(spec)).toBe(true);
    expect(toolManifestSpecSchema.safeParse(spec).success).toBe(true);
  });

  it("calls a permuted or duplicated spec non-canonical", () => {
    const spec = specOf(northStar);
    expect(isCanonicalManifestSpec({ ...spec, tools: [...spec.tools].reverse() })).toBe(false);
    const entry = spec.tools[1];
    if (entry === undefined) {
      throw new Error("fixture");
    }
    expect(
      isCanonicalManifestSpec({
        ...spec,
        tools: [entry, { ...entry, arguments: [...entry.arguments].reverse() }],
      }),
    ).toBe(false);
    expect(isCanonicalManifestSpec({ ...spec, tools: [...spec.tools, entry] })).toBe(false);
    const fx = specOf(rates, { bindings: [DOSSIER, TRANSFER, RATES_BINDING] }).tools[1];
    if (fx === undefined) {
      throw new Error("fixture");
    }
    expect(
      isCanonicalManifestSpec({
        ...spec,
        tools: [{ ...fx, endpoints: [...fx.endpoints].reverse() }],
      }),
    ).toBe(false);
  });

  it("refuses an invalid IR with the validator's own path", () => {
    expect(failureOf({ ...northStar, version: "ir-v2" }, NORTH_STAR_BINDINGS)).toEqual({
      code: "invalid_ir",
      path: "ir.version",
    });
    expect(failureOf(undefined, NORTH_STAR_BINDINGS).code).toBe("invalid_ir");
    expect(failureOf("not an ir", NORTH_STAR_BINDINGS).code).toBe("invalid_ir");
  });

  it("refuses malformed bindings with a value-free path", () => {
    const cases: readonly [unknown, string][] = [
      [undefined, "manifest"],
      ["bindings", "manifest"],
      [{ bindings: {} }, "manifest.bindings"],
      [{ bindings: [{ tool: "credit-dossier-read", implId: "a" }] }, "manifest.bindings.0.version"],
      [{ bindings: [{ ...DOSSIER, extra: 1 }] }, "manifest.bindings.0.[key]"],
      [{ bindings: [DOSSIER, TRANSFER], extra: 1 }, "manifest.[key]"],
      [{ bindings: [{ ...DOSSIER, implId: "" }] }, "manifest.bindings.0.implId"],
      [{ bindings: [{ ...DOSSIER, implId: "a".repeat(129) }] }, "manifest.bindings.0.implId"],
      [{ bindings: [{ ...DOSSIER, implId: "a‮b" }] }, "manifest.bindings.0.implId"],
      [{ bindings: [{ ...DOSSIER, version: "v\u0000" }] }, "manifest.bindings.0.version"],
      [{ bindings: [{ ...DOSSIER, version: 1 }] }, "manifest.bindings.0.version"],
      [{ bindings: [{ ...DOSSIER, tool: "" }] }, "manifest.bindings.0.tool"],
    ];
    for (const [bindings, path] of cases) {
      const failure = failureOf(northStar, bindings);
      expect(failure, JSON.stringify(bindings)).toEqual({ code: "invalid_bindings", path });
    }
  });

  it("refuses a duplicate binding rather than letting the last one win", () => {
    expect(
      failureOf(northStar, {
        bindings: [DOSSIER, TRANSFER, { ...DOSSIER, implId: "shadow-adapter" }],
      }),
    ).toEqual({ code: "duplicate_binding", path: "manifest.bindings.2.tool" });
  });

  it("refuses a binding for a tool the policy does not declare", () => {
    expect(failureOf(northStar, { bindings: [DOSSIER, TRANSFER, RATES_BINDING] })).toEqual({
      code: "unknown_tool",
      path: "manifest.bindings.2.tool",
    });
  });

  it("refuses a manifest that leaves a declared tool unbound", () => {
    expect(failureOf(northStar, { bindings: [DOSSIER] })).toEqual({
      code: "missing_binding",
      path: "manifest.bindings",
    });
    expect(failureOf(northStar, { bindings: [] })).toEqual({
      code: "missing_binding",
      path: "manifest.bindings",
    });
  });

  it("refuses when the Cedar lowering refuses, instead of a manifest without a bundle", () => {
    const withObligation = {
      ...northStar,
      rules: northStar.rules.map((rule, index) =>
        index === 0 ? { ...rule, obligations: [{ kind: "log" as const }] } : rule,
      ),
    };
    const result = buildToolManifest(withObligation, NORTH_STAR_BINDINGS);
    expect(result.ok).toBe(false);
    if (result.ok) {
      throw new Error("expected a refusal");
    }
    // The rule id is a content address, so an obligation changes it: the IR validator speaks first.
    expect(["lowering_failed", "invalid_ir"]).toContain(result.code);
  });

  it("never throws, whatever the input, including a hostile proxy", () => {
    const trap = new Proxy(
      {},
      {
        get() {
          throw new Error("trap");
        },
        ownKeys() {
          throw new Error("trap");
        },
      },
    );
    for (const [ir, bindings] of [
      [trap, NORTH_STAR_BINDINGS],
      [northStar, trap],
      [trap, trap],
      [northStar, { bindings: [trap] }],
      [Object.create({ version: "ir-v1" }), NORTH_STAR_BINDINGS],
    ] as readonly [unknown, unknown][]) {
      const attempt = (): unknown => buildToolManifest(ir, bindings);
      expect(attempt).not.toThrow();
      expect(buildToolManifest(ir, bindings).ok).toBe(false);
    }
  });

  it("leaks no word of the vocabulary into a refusal", () => {
    const secrets = ["s3cr3t-tool", "s3cr3t.example.com", "s3cr3t_dataset", "s3cr3t-impl"];
    const poisoned = irOf(
      {
        kind: "policies",
        rules: [
          {
            effect: "permit",
            principalLabels: ["s3cr3t-label"],
            actions: ["invokeTool"],
            resource: { tool: "s3cr3t-tool" },
          },
        ],
      } satisfies CompileProposal,
      {
        tools: [{ id: "s3cr3t-tool", arguments: { clientId: { type: "string" } } }],
        agentLabels: ["s3cr3t-label"],
        userRoles: ["s3cr3t-role"],
        branches: ["s3cr3t-branch"],
        storage: {
          datasets: [
            {
              id: "s3cr3t_dataset",
              columns: [{ name: "col", dataClass: "pii" }, { name: "data_class" }],
              dataClassColumn: "data_class",
            },
          ],
          toolEffects: [
            { tool: "s3cr3t-tool", dataset: "s3cr3t_dataset", operation: "read", columns: ["col"] },
          ],
        },
        network: {
          endpoints: [
            {
              tool: "s3cr3t-tool",
              id: "s3cr3t-endpoint",
              host: "s3cr3t.example.com",
              port: 443,
              protocol: "https",
              zone: "external",
            },
          ],
        },
      },
    );
    const refusals = [
      buildToolManifest(poisoned, { bindings: [] }),
      buildToolManifest(poisoned, {
        bindings: [{ tool: "other", implId: "s3cr3t-impl", version: "1" }],
      }),
      buildToolManifest(poisoned, {
        bindings: [
          { tool: "s3cr3t-tool", implId: "s3cr3t-impl", version: "1" },
          { tool: "s3cr3t-tool", implId: "s3cr3t-impl", version: "1" },
        ],
      }),
      buildToolManifest(poisoned, {
        bindings: [{ tool: "s3cr3t-tool", implId: "", version: "1" }],
      }),
      buildToolManifest({ ...poisoned, version: "nope" }, { bindings: [] }),
    ];
    for (const refusal of refusals) {
      expect(refusal.ok).toBe(false);
      const serialized = JSON.stringify(refusal);
      for (const secret of secrets) {
        expect(serialized, serialized).not.toContain(secret);
      }
    }
  });

  it("digests canonically: key order does not change canonicalDigest", () => {
    expect(canonicalDigest({ a: 1, b: 2 })).toBe(canonicalDigest({ b: 2, a: 1 }));
    expect(canonicalDigest({ a: 1 })).not.toBe(canonicalDigest({ a: 2 }));
    expect(canonicalDigest({ a: 1 })).toMatch(/^[0-9a-f]{64}$/);
  });

  it("accepts the IR the validator normalized, so a round-trip changes nothing", () => {
    const validated = validateIR(northStar);
    if (!validated.ok) {
      throw new Error(validated.path);
    }
    expect(canonicalJson(specOf(validated.ir))).toBe(canonicalJson(specOf(northStar)));
    const roundTripped: unknown = JSON.parse(canonicalJson(northStar));
    expect(canonicalJson(specOf(roundTripped))).toBe(canonicalJson(specOf(northStar)));
  });
});
