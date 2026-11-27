import { createPolicyCompiler } from "@mcpshield/policy-compiler";
import { createSecurityGate } from "@mcpshield/security-gate";
import { canonicalJson, contentId } from "@mcpshield/security-ir";
import { beforeAll, describe, expect, it } from "vitest";

import { DEFAULT_CORPUS_IDS, projectAttacks } from "./attacks";
import { exportPassport, parsePassport } from "./passport-file";
import { sealPassport } from "./seal";
import {
  artifactsOf,
  FIXED_CLOCK,
  FOREIGN_VERIFIER,
  liftOrThrow,
  NORTH_STAR_CONTEXT,
  NORTH_STAR_PROPOSAL,
  NORTH_STAR_REQUIREMENT,
  NORTH_STAR_VOCABULARY,
  northStarTarget,
  resealForged,
  RFC8032_TEST1,
  scriptedModel,
  TEST_SIGNER,
  TEST_VERIFIER,
  withSection,
} from "./test-support";
import type { Passport, PassportInput } from "./types";
import { verifyPassport } from "./verify";

/**
 * The whole chain with the real components: policy-compiler (scripted model) → liftToIR → four
 * lowerings → crossLayerCheck → security-gate (20 attacks against the real composition) →
 * sealPassport → verifyPassport, then the three ways a passport can lie.
 */

let input: PassportInput;
let passport: Passport;
let compiledBundle: {
  readonly policies: Readonly<Record<string, string>>;
  readonly schema: string;
};

beforeAll(async () => {
  const compiled = await createPolicyCompiler(scriptedModel(NORTH_STAR_PROPOSAL)).compile(
    NORTH_STAR_REQUIREMENT,
    NORTH_STAR_CONTEXT,
  );
  if (compiled.status !== "compiled") {
    throw new Error(compiled.status);
  }
  compiledBundle = { policies: compiled.policies, schema: compiled.schema };
  const ir = liftOrThrow(NORTH_STAR_PROPOSAL, NORTH_STAR_VOCABULARY);
  const artifacts = artifactsOf(ir);
  const report = await createSecurityGate().run(northStarTarget(compiledBundle));
  const attacks = projectAttacks(report, { irId: contentId("ir", ir), cedar: compiledBundle });
  if (!attacks.ok) {
    throw new Error(attacks.code);
  }
  input = { requirement: NORTH_STAR_REQUIREMENT, ir, ...artifacts, attacks: attacks.attacks };
  const sealed = sealPassport(input, { signer: TEST_SIGNER, clock: FIXED_CLOCK });
  if (!sealed.ok) {
    throw new Error(sealed.code);
  }
  passport = sealed.passport;
}, 180_000);

function codes(candidate: unknown): string[] {
  return verifyPassport(candidate, { verifier: TEST_VERIFIER }).failures.map(
    (failure) => `${failure.code}/${failure.detail}`,
  );
}

describe("north-star passport end to end", () => {
  it("the real gate run is 20/20 and the sealed passport verifies", () => {
    expect(input.attacks).toMatchObject({
      corpus: "default",
      passed: true,
      totalAttacks: 20,
      defeated: 20,
    });
    expect(input.attacks.results.map((result) => result.id).sort()).toEqual(
      [...DEFAULT_CORPUS_IDS].sort(),
    );
    expect(input.consistency).toMatchObject({ consistent: true, fullyEnforced: true });
    expect(verifyPassport(passport, { verifier: TEST_VERIFIER })).toEqual({
      valid: true,
      failures: [],
    });
  });

  it("the Cedar layer in the passport is exactly what the compiler produced", () => {
    expect(canonicalJson(passport.layers.cedar)).toBe(canonicalJson(compiledBundle));
  });

  it("a tampered IR under the original signature: bad signature and a wrong address", () => {
    const ir = {
      ...passport.ir,
      rules: passport.ir.rules.filter((rule) => rule.effect === "allow"),
    };
    const failures = codes(withSection(passport, "ir", ir));
    expect(failures).toContain("bad_signature/signature");
    expect(failures).toContain("ir_address_mismatch/irId");
    expect(failures).toContain("digest_mismatch/ir");
  });

  it("a tampered database layer re-signed with a valid key: caught by re-derivation", () => {
    const forged = resealForged(
      withSection(passport, "layers", {
        ...passport.layers,
        database: { ...passport.layers.database, revokes: [], rowPolicies: [] },
      }),
      TEST_SIGNER,
    );
    expect(codes(forged)).toEqual(["layer_mismatch:database/database"]);
  });

  it("the exported file round-trips to a valid passport and is rejected by another key", () => {
    const text = exportPassport(passport);
    const parsed = parsePassport(text);
    expect(parsed.ok).toBe(true);
    if (!parsed.ok) {
      return;
    }
    expect(verifyPassport(parsed.value, { verifier: TEST_VERIFIER })).toEqual({
      valid: true,
      failures: [],
    });
    expect(verifyPassport(parsed.value, { verifier: FOREIGN_VERIFIER })).toEqual({
      valid: false,
      failures: [{ code: "bad_signature", detail: "signature" }],
    });
  });

  it("the file carries no key material and no attack evidence text", () => {
    const text = exportPassport(passport);
    expect(text).not.toContain(RFC8032_TEST1.privateKey);
    expect(text).not.toContain(Buffer.from(RFC8032_TEST1.privateKey, "hex").toString("base64"));
    expect(text).not.toContain('evidence"');
    expect(text).toContain('"verification": "recorded_run"');
    expect(passport.signature?.keyId).toBe(TEST_VERIFIER.keyId);
  });
});
