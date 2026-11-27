import { createPolicyCompiler } from "@mcpshield/policy-compiler";
import {
  buildToolManifest,
  canonicalDigest,
  canonicalJson,
  cedarLowering,
  contentId,
  type SignedToolManifest,
  type ToolManifestSpec,
} from "@mcpshield/security-ir";
import {
  createPolicyEnforcedMcpServer,
  ServerFactoryError,
  validateManifestBinding,
  type ManifestBindingCode,
  type ManifestVerifier,
  type PolicyEnforcedServerConfig,
  type UpstreamBindings,
} from "@mcpshield/server-factory";
import { beforeAll, describe, expect, it } from "vitest";

import {
  FIXED_CLOCK,
  FOREIGN_SIGNER,
  liftOrThrow,
  NORTH_STAR_CONTEXT,
  NORTH_STAR_PROPOSAL,
  NORTH_STAR_REQUIREMENT,
  NORTH_STAR_VOCABULARY,
  scriptedModel,
  TEST_SIGNER,
  TEST_VERIFIER,
} from "./test-support";
import { sealToolManifest } from "./tool-manifest-seal";
import { verifyToolManifest } from "./tool-manifest-verify";
import type { Verifier } from "./types";

/**
 * Domain 06 end to end with the real components: policy-compiler (scripted model) → liftToIR →
 * buildToolManifest → sealToolManifest → a real policy-enforced MCP server that refuses to be
 * built when the manifest does not bind.
 *
 * This test lives here, not in server-factory, because `server-factory --dev--> evidence` closes a
 * turbo cycle through security-gate and audit, while this direction does not. It is also the only
 * place where the sealing side and the enforcing side are both in scope, so it is what holds their
 * bytes — not just their types — in agreement.
 */

type Same<A, B> = [A] extends [B] ? ([B] extends [A] ? true : false) : false;

const BINDINGS: UpstreamBindings = {
  "credit-dossier-read": { implId: "core-banking-adapter", version: "2.4.1" },
  "transfer-funds": { implId: "payments-adapter", version: "1.0.0" },
};

let bundle: PolicyEnforcedServerConfig["bundle"];
let irHash: string;
let spec: ToolManifestSpec;
let manifest: SignedToolManifest;

beforeAll(async () => {
  const compiled = await createPolicyCompiler(scriptedModel(NORTH_STAR_PROPOSAL)).compile(
    NORTH_STAR_REQUIREMENT,
    NORTH_STAR_CONTEXT,
  );
  if (compiled.status !== "compiled") {
    throw new Error(compiled.status);
  }
  bundle = { policies: compiled.policies, schema: compiled.schema };
  const ir = liftOrThrow(NORTH_STAR_PROPOSAL, NORTH_STAR_VOCABULARY);
  irHash = contentId("ir", ir);
  const built = buildToolManifest(ir, {
    bindings: Object.entries(BINDINGS).map(([tool, binding]) => ({ tool, ...binding })),
  });
  if (!built.ok) {
    throw new Error(`${built.code} ${built.path}`);
  }
  spec = built.spec;
  const result = sealToolManifest(spec, { signer: TEST_SIGNER, clock: FIXED_CLOCK });
  if (!result.ok) {
    throw new Error(result.code);
  }
  manifest = result.manifest;
});

function configOf(overrides: Partial<PolicyEnforcedServerConfig> = {}): PolicyEnforcedServerConfig {
  const pdp: PolicyEnforcedServerConfig["pdp"] = {
    info: { backend: "cedar", backendVersion: "fake", languageVersion: "fake" },
    authorize: () => ({ decision: "deny", reasons: [], errors: [] }),
    validate: () => ({ valid: true, errors: [], warnings: [] }),
  };
  return {
    bundle,
    vocabulary: {
      "credit-dossier-read": {
        server: "core-banking",
        sensitivity: "high",
        arguments: { clientId: { type: "string", required: true } },
      },
      "transfer-funds": {
        server: "payments",
        sensitivity: "critical",
        arguments: {
          amount: { type: "long" },
          currency: { type: "string" },
          recipients: { type: "set<string>" },
        },
      },
    },
    pdp,
    upstream: { execute: () => Promise.resolve({ kind: "ok", content: [] }) },
    principalResolver: {
      resolve: () =>
        Promise.resolve({
          agent: { id: "agent-1", labels: ["credit_officer"] },
          requestContext: { branch: "almaty", hour: 10, dataClass: "internal" },
        }),
    },
    audit: { record: () => Promise.resolve() },
    serverName: "evorra-manifest-integration",
    serverVersion: "1.0.0",
    manifest,
    manifestVerifier: TEST_VERIFIER,
    irHash,
    upstreamBindings: BINDINGS,
    ...overrides,
  };
}

function refusalOf(
  overrides: Partial<PolicyEnforcedServerConfig>,
): ManifestBindingCode | undefined {
  try {
    createPolicyEnforcedMcpServer(configOf(overrides));
  } catch (error: unknown) {
    if (error instanceof ServerFactoryError) {
      expect(error.field).toBe("manifest");
      return error.detail?.code;
    }
    throw error;
  }
  throw new Error("expected a refusal");
}

describe("tool manifest, compiler to server", () => {
  it("binds a sealed manifest to a server built from the real compiler output", () => {
    // The manifest digests the bundle the open compiler lowers; the server is handed the bundle
    // policy-compiler produced. The two must be the same bytes, or the binding proves nothing.
    const lowered = cedarLowering.lower(liftOrThrow(NORTH_STAR_PROPOSAL, NORTH_STAR_VOCABULARY));
    if (!lowered.ok) {
      throw new Error(lowered.code);
    }
    expect(canonicalJson(lowered.output)).toBe(canonicalJson(bundle));
    expect(spec.cedarBundleDigest).toBe(canonicalDigest(bundle));
    expect(spec.irId).toBe(irHash);
    expect(spec.tools.map((entry) => entry.tool)).toEqual([
      "credit-dossier-read",
      "transfer-funds",
    ]);
    expect(verifyToolManifest(manifest, { verifier: TEST_VERIFIER }).valid).toBe(true);
    expect(() => createPolicyEnforcedMcpServer(configOf())).not.toThrow();
  });

  it("refuses the server when the deployment does not match the sealed manifest", () => {
    expect(
      refusalOf({
        upstreamBindings: { ...BINDINGS, "transfer-funds": { implId: "rogue", version: "1.0.0" } },
      }),
    ).toBe("manifest_impl_mismatch");
    expect(refusalOf({ irHash: "ir-ffffffffffffffffffffffffffffffff" })).toBe(
      "manifest_ir_mismatch",
    );
    expect(
      refusalOf({
        bundle: {
          policies: { ...bundle.policies, "permit-9999": "permit(principal, action, resource);" },
          schema: bundle.schema,
        },
      }),
    ).toBe("manifest_bundle_mismatch");
    // A tool added to the server but not to the policy's manifest.
    expect(
      refusalOf({
        vocabulary: {
          ...configOf().vocabulary,
          "journal-close": { server: "ledger", sensitivity: "critical", arguments: {} },
        },
      }),
    ).toBe("manifest_tool_missing");
  });

  it("refuses a manifest sealed by another key, and agrees with verifyToolManifest", () => {
    const foreign = sealToolManifest(spec, { signer: FOREIGN_SIGNER, clock: FIXED_CLOCK });
    if (!foreign.ok) {
      throw new Error(foreign.code);
    }
    expect(refusalOf({ manifest: foreign.manifest })).toBe("manifest_unverified");
    // The two sides reach the same verdict on the same inputs: accept together, refuse together.
    for (const candidate of [manifest, foreign.manifest]) {
      const verified = verifyToolManifest(candidate, { verifier: TEST_VERIFIER }).valid;
      const bound =
        validateManifestBinding({
          manifest: candidate,
          verifier: TEST_VERIFIER,
          irHash,
          bundle,
          toolArguments: new Map([
            ["credit-dossier-read", { clientId: { type: "string", required: true } }],
            [
              "transfer-funds",
              {
                amount: { type: "long" },
                currency: { type: "string" },
                recipients: { type: "set<string>" },
              },
            ],
          ]),
          upstreamBindings: BINDINGS,
        }) === undefined;
      expect(bound).toBe(verified);
    }
  });

  it("holds the two packages' ports and envelope in one shape", () => {
    // Drift between the signing port here and the verifying port there fails `pnpm typecheck`,
    // not merely this test.
    const portsMatch: Same<Verifier, ManifestVerifier> = true;
    const envelopeMatches: Same<
      NonNullable<PolicyEnforcedServerConfig["manifest"]>,
      SignedToolManifest
    > = true;
    expect([portsMatch, envelopeMatches]).toEqual([true, true]);
    // And the port the evidence verifier exposes really is usable as the factory's.
    const asFactoryPort: ManifestVerifier = TEST_VERIFIER;
    expect(asFactoryPort.keyId).toBe(TEST_VERIFIER.keyId);
  });
});
