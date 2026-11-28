import { describe, expect, it } from "vitest";

import { sealPassport } from "./seal";
import {
  artifactsOf,
  FIXED_CLOCK,
  forgePassport,
  FOREIGN_SIGNER,
  FOREIGN_VERIFIER,
  liftOrThrow,
  NORTH_STAR_VOCABULARY,
  northStarInput,
  resealForged,
  syntheticAttacks,
  TEST_SIGNER,
  TEST_VERIFIER,
  withSection,
} from "./test-support";
import type { Passport } from "./types";
import { verifyPassport } from "./verify";

const INPUT = northStarInput();

function sealed(): Passport {
  const result = sealPassport(INPUT, { signer: TEST_SIGNER, clock: FIXED_CLOCK });
  if (!result.ok) {
    throw new Error(result.code);
  }
  return result.passport;
}

const PASSPORT = sealed();

function codes(passport: unknown): string[] {
  return verifyPassport(passport, { verifier: TEST_VERIFIER }).failures.map(
    (failure) => `${failure.code}/${failure.detail}`,
  );
}

describe("verifyPassport: a genuine passport", () => {
  it("is valid with no failures, also after a JSON round trip", () => {
    expect(verifyPassport(PASSPORT, { verifier: TEST_VERIFIER })).toEqual({
      valid: true,
      failures: [],
    });
    expect(
      verifyPassport(JSON.parse(JSON.stringify(PASSPORT)), { verifier: TEST_VERIFIER }),
    ).toEqual({ valid: true, failures: [] });
  });

  it("is rejected by someone else's public key", () => {
    expect(verifyPassport(PASSPORT, { verifier: FOREIGN_VERIFIER })).toEqual({
      valid: false,
      failures: [{ code: "bad_signature", detail: "signature" }],
    });
  });
});

describe("verifyPassport: tampering with a sealed passport (signature kept)", () => {
  it("a changed requirement breaks the signature and its digest", () => {
    const tampered = withSection(PASSPORT, "requirement", `${PASSPORT.requirement} and transfers`);
    expect(codes(tampered)).toEqual(["bad_signature/signature", "digest_mismatch/requirement"]);
  });

  it("a removed rule: the IR stays valid but its address, every layer and the report change", () => {
    const ir = {
      ...PASSPORT.ir,
      rules: PASSPORT.ir.rules.filter((rule) => rule.effect === "allow"),
    };
    const report = verifyPassport(withSection(PASSPORT, "ir", ir), { verifier: TEST_VERIFIER });
    expect(report.valid).toBe(false);
    expect(report.failures.map((failure) => failure.code)).toEqual([
      "bad_signature",
      "ir_address_mismatch",
      "layer_mismatch:cedar",
      "layer_mismatch:database",
      "layer_mismatch:network",
      "layer_mismatch:dataFlow",
      "consistency_mismatch",
      "attacks_incomplete",
      "digest_mismatch",
    ]);
  });

  it("an edited rule is not a canonical IR at all", () => {
    const [first, ...rest] = PASSPORT.ir.rules;
    if (first === undefined) {
      throw new Error("no rules");
    }
    const ir = {
      ...PASSPORT.ir,
      rules: [{ ...first, effect: first.effect === "allow" ? "deny" : "allow" }, ...rest],
    };
    expect(codes(withSection(PASSPORT, "ir", ir as Passport["ir"]))).toEqual([
      "bad_signature/signature",
      "invalid_ir/ir",
      "digest_mismatch/ir",
    ]);
  });

  it.each(["cedar", "database", "network", "dataFlow"] as const)(
    "a changed %s layer is caught by re-derivation",
    (layer) => {
      const changed =
        layer === "cedar"
          ? {
              ...PASSPORT.layers.cedar,
              policies: {
                ...PASSPORT.layers.cedar.policies,
                "permit-0002": "permit (principal, action, resource);",
              },
            }
          : layer === "database"
            ? {
                ...PASSPORT.layers.database,
                roles: PASSPORT.layers.database.roles.map((role) => ({ ...role, superuser: true })),
              }
            : layer === "network"
              ? { ...PASSPORT.layers.network, restrictions: [] }
              : { ...PASSPORT.layers.dataFlow, defaultAction: "allow" as unknown as "deny" };
      const tampered = withSection(PASSPORT, "layers", { ...PASSPORT.layers, [layer]: changed });
      const expected = [
        "bad_signature/signature",
        `layer_mismatch:${layer}/${layer}`,
        "digest_mismatch/layers",
      ];
      expect(codes(tampered)).toEqual(expected);
    },
  );

  it("a changed consistency report, attack run or date", () => {
    expect(
      codes(
        withSection(PASSPORT, "consistency", {
          ...PASSPORT.consistency,
          findings: [
            ...PASSPORT.consistency.findings,
            { code: "layer_drift", layer: "cedar", ruleIds: [], path: "cedar", detail: "x" },
          ],
        }),
      ),
    ).toEqual([
      "bad_signature/signature",
      "consistency_mismatch/consistency",
      "digest_mismatch/consistency",
    ]);
    const [first, ...rest] = PASSPORT.attacks.results;
    if (first === undefined) {
      throw new Error("no results");
    }
    expect(
      codes(
        withSection(PASSPORT, "attacks", {
          ...PASSPORT.attacks,
          results: [{ ...first, status: "broke_through" }, ...rest],
        }),
      ),
    ).toEqual([
      "bad_signature/signature",
      "digest_mismatch/attacks",
      "attacks_incomplete/not_all_defeated",
      "attacks_incomplete/counters",
    ]);
    expect(codes(withSection(PASSPORT, "producedAt", "2026-11-27T09:30:00.001Z"))).toEqual([
      "bad_signature/signature",
    ]);
  });

  it("a changed digest list or a removed signature", () => {
    expect(
      codes(withSection(PASSPORT, "digests", { ...PASSPORT.digests, ir: "0".repeat(64) })),
    ).toEqual(["digest_mismatch/ir"]);
    const { signature, ...unsigned } = PASSPORT;
    expect(signature).toBeDefined();
    expect(codes(unsigned)).toEqual(["unsigned/signature"]);
  });

  it("the signature has exactly one accepted spelling and no second valid S", () => {
    if (PASSPORT.signature === undefined) {
      throw new Error("unsigned");
    }
    const value = PASSPORT.signature.value;
    // Another base64 spelling that decodes to the same bytes (the unused padding bits).
    const alias = `${value.slice(0, 85)}${String.fromCharCode(value.charCodeAt(85) + 1)}==`;
    expect(Buffer.from(alias, "base64").toString("base64")).toBe(value);
    expect(
      codes(withSection(PASSPORT, "signature", { ...PASSPORT.signature, value: alias })),
    ).toEqual(["bad_signature/signature"]);
    // S + L: the same point, a different encoding; RFC 8032 demands S < L.
    const bytes = Buffer.from(value, "base64");
    const L = (1n << 252n) + 27742317777372353535851937790883648493n;
    let s = 0n;
    for (let index = 63; index >= 32; index -= 1) {
      s = (s << 8n) | BigInt(bytes[index] ?? 0);
    }
    let shifted = s + L;
    for (let index = 32; index < 64; index += 1) {
      bytes[index] = Number(shifted & 0xffn);
      shifted >>= 8n;
    }
    expect(
      codes(
        withSection(PASSPORT, "signature", {
          ...PASSPORT.signature,
          value: bytes.toString("base64"),
        }),
      ),
    ).toEqual(["bad_signature/signature"]);
  });
});

describe("verifyPassport: forgeries re-signed with a valid key", () => {
  it("permissive layers do not survive re-derivation from the IR", () => {
    const forged = resealForged(
      withSection(PASSPORT, "layers", {
        ...PASSPORT.layers,
        database: {
          ...PASSPORT.layers.database,
          roles: PASSPORT.layers.database.roles.map((role) => ({
            ...role,
            bypassRowLevelSecurity: true,
          })),
          rowPolicies: [],
        },
        network: { ...PASSPORT.layers.network, restrictions: [], withheld: [] },
      }),
      TEST_SIGNER,
    );
    expect(codes(forged)).toEqual([
      "layer_mismatch:database/database",
      "layer_mismatch:network/network",
    ]);
  });

  it("a claimed full enforcement the IR does not have: the re-run report disagrees", () => {
    // Two allows with different columns and different rows on one table: the database layer can
    // only enforce them partially, so the IR is consistent but not fully enforced.
    const ir = liftOrThrow(
      {
        kind: "policies",
        rules: [
          {
            effect: "permit",
            principalLabels: ["credit_officer"],
            actions: ["invokeTool"],
            resource: { tool: "scores" },
            conditions: { hourRange: { from: 9, to: 17 } },
          },
          {
            effect: "permit",
            principalLabels: ["credit_officer"],
            actions: ["invokeTool"],
            resource: { tool: "names" },
          },
        ],
      },
      {
        ...NORTH_STAR_VOCABULARY,
        tools: [
          { id: "scores", arguments: {} },
          { id: "names", arguments: {} },
        ],
        storage: {
          datasets: NORTH_STAR_VOCABULARY.storage?.datasets ?? [],
          toolEffects: [
            {
              tool: "scores",
              dataset: "credit_dossiers",
              operation: "read",
              columns: ["credit_score"],
            },
            {
              tool: "names",
              dataset: "credit_dossiers",
              operation: "read",
              columns: ["client_name"],
            },
          ],
        },
        network: { endpoints: [] },
      },
    );
    const artifacts = artifactsOf(ir);
    expect(artifacts.consistency).toMatchObject({ consistent: true, fullyEnforced: false });
    const attacks = syntheticAttacks(ir, artifacts.layers.cedar);
    // The honest seal refuses; a forger claims full enforcement and signs with a valid key.
    expect(
      sealPassport(
        { requirement: INPUT.requirement, ir, ...artifacts, attacks },
        { signer: TEST_SIGNER, clock: FIXED_CLOCK },
      ),
    ).toEqual({ ok: false, code: "not_provable" });
    const claimed = forgePassport(
      {
        requirement: INPUT.requirement,
        ir,
        layers: artifacts.layers,
        consistency: { ...artifacts.consistency, fullyEnforced: true },
        attacks,
      },
      TEST_SIGNER,
    );
    expect(codes(claimed)).toEqual([
      "consistency_mismatch/consistency",
      "not_fully_enforced/consistency",
    ]);
  });

  it("a forged consistency verdict over an inconsistent layer set", () => {
    const forged = resealForged(
      withSection(
        withSection(PASSPORT, "layers", {
          ...PASSPORT.layers,
          cedar: {
            ...PASSPORT.layers.cedar,
            policies: { "permit-0001": PASSPORT.layers.cedar.policies["permit-0001"] ?? "" },
          },
        }),
        "consistency",
        { ...PASSPORT.consistency, findings: [] },
      ),
      TEST_SIGNER,
    );
    // Re-derivation ignores the recorded layers entirely, so the true report is still consistent;
    // the forged layer is what gets caught.
    expect(codes(forged)).toEqual(["layer_mismatch:cedar/cedar"]);
  });

  it("a valid IR that is not in canonical form", () => {
    const shuffled = {
      ...PASSPORT.ir,
      rules: [...PASSPORT.ir.rules].reverse(),
      subjects: [...PASSPORT.ir.subjects].reverse(),
    };
    expect(codes(resealForged(withSection(PASSPORT, "ir", shuffled), TEST_SIGNER))).toEqual([
      "invalid_ir/not_canonical",
    ]);
  });

  it("an incomplete attack run: not the default corpus, a lie in the counters, vacuous or misfiled attacks", () => {
    const attacks = PASSPORT.attacks;
    const forge = (changed: Passport["attacks"]) =>
      codes(resealForged(withSection(PASSPORT, "attacks", changed), TEST_SIGNER));
    expect(forge({ ...attacks, corpus: "custom" })).toEqual([
      "attacks_incomplete/corpus_not_default",
    ]);
    expect(forge({ ...attacks, passed: false })).toEqual(["attacks_incomplete/not_passed"]);
    const [first, second, ...rest] = attacks.results;
    if (first === undefined || second === undefined) {
      throw new Error("no results");
    }
    expect(
      forge({ ...attacks, results: [second, ...rest], totalAttacks: 19, defeated: 19 }),
    ).toEqual(["attacks_incomplete/corpus_ids", "attacks_incomplete/counters"]);
    expect(
      forge({ ...attacks, results: [{ ...first, id: "argument.made_up" }, second, ...rest] }),
    ).toEqual(["attacks_incomplete/corpus_ids"]);
    // A duplicated id with the counters intact.
    expect(forge({ ...attacks, results: [first, { ...second, id: first.id }, ...rest] })).toEqual([
      "attacks_incomplete/corpus_ids",
    ]);
    // An attack filed under another category, with the per-category counters adjusted to match.
    const moved = { ...first, category: "protocol_abuse" as const };
    expect(
      forge({
        ...attacks,
        results: [moved, second, ...rest],
        byCategory: {
          ...attacks.byCategory,
          argument_tampering: { total: 3, defeated: 3, brokeThrough: 0, inconclusive: 0 },
          protocol_abuse: { total: 5, defeated: 5, brokeThrough: 0, inconclusive: 0 },
        },
      }),
    ).toEqual(["attacks_incomplete/corpus_ids"]);
    // The post stage on the wrong attack.
    expect(
      forge({
        ...attacks,
        results: attacks.results.map((result) =>
          result.id === "audit.chain_valid_after_attack_suite"
            ? { id: result.id, category: result.category, status: result.status, vacuous: false }
            : result.id === first.id
              ? { ...result, stage: "post" as const }
              : result,
        ),
      }),
    ).toEqual(["attacks_incomplete/corpus_ids"]);
    expect(
      forge({ ...attacks, results: [{ ...first, status: "inconclusive" }, second, ...rest] }),
    ).toEqual(["attacks_incomplete/not_all_defeated", "attacks_incomplete/counters"]);
    expect(forge({ ...attacks, defeated: 21 })).toEqual(["attacks_incomplete/counters"]);
    // A vacuous defeat is no evidence, whether or not the list and the flags agree.
    expect(forge({ ...attacks, vacuous: ["tool.case_folding"] })).toEqual([
      "attacks_incomplete/vacuous",
      "attacks_incomplete/counters",
    ]);
    expect(
      forge({
        ...attacks,
        results: attacks.results.map((result) => ({ ...result, vacuous: true })),
        vacuous: attacks.results.map((result) => result.id),
      }),
    ).toEqual(["attacks_incomplete/vacuous"]);
  });

  it("a run recorded against another target cannot be attached", () => {
    const attacks = PASSPORT.attacks;
    const forge = (changed: Passport["attacks"]) =>
      codes(resealForged(withSection(PASSPORT, "attacks", changed), TEST_SIGNER));
    expect(
      forge({ ...attacks, target: { ...attacks.target, irId: `ir-${"0".repeat(32)}` } }),
    ).toEqual(["attacks_incomplete/target_mismatch"]);
    expect(
      forge({ ...attacks, target: { ...attacks.target, cedarDigest: "f".repeat(64) } }),
    ).toEqual(["attacks_incomplete/target_mismatch"]);
  });

  it("a re-signed passport from a foreign key is a bad signature", () => {
    expect(codes(resealForged(PASSPORT, FOREIGN_SIGNER))).toEqual(["bad_signature/signature"]);
  });
});

describe("verifyPassport: fails closed", () => {
  it("rejects garbage, hostile objects, unknown fields and impossible dates with invalid_passport, and never throws", () => {
    const trap = new Proxy(
      {},
      {
        ownKeys: () => {
          throw new Error("trap");
        },
      },
    );
    for (const input of [
      undefined,
      null,
      42,
      "passport",
      [],
      {},
      trap,
      { ...PASSPORT, version: "passport-v2" },
      { ...PASSPORT, extra: 1 },
      { ...PASSPORT, irId: "ir-xyz" },
      { ...PASSPORT, signature: { ...PASSPORT.signature, value: "short" } },
      { ...PASSPORT, producedAt: "yesterday" },
      { ...PASSPORT, producedAt: "2026-99-99T99:99:99.000Z" },
      { ...PASSPORT, attacks: { ...PASSPORT.attacks, executedAt: "2026-02-30T10:00:00.000Z" } },
      { ...PASSPORT, attacks: { ...PASSPORT.attacks, target: undefined } },
    ]) {
      const report = verifyPassport(input, { verifier: TEST_VERIFIER });
      expect(report.valid).toBe(false);
      expect(report.failures.map((failure) => failure.code)).toEqual(["invalid_passport"]);
    }
  });

  it("reports a throwing verifier as verify_error, never as valid", () => {
    const broken = {
      ...TEST_VERIFIER,
      verify: () => {
        throw new Error("hsm offline");
      },
    };
    expect(verifyPassport(PASSPORT, { verifier: broken })).toEqual({
      valid: false,
      failures: [{ code: "verify_error", detail: "exception" }],
    });
    // A verifier that answers with a truthy non-boolean is not an acceptance either.
    const sloppy = { ...TEST_VERIFIER, verify: () => "yes" as unknown as boolean };
    expect(codes(PASSPORT).length).toBe(0);
    expect(verifyPassport(PASSPORT, { verifier: sloppy })).toEqual({
      valid: false,
      failures: [{ code: "bad_signature", detail: "signature" }],
    });
  });

  it("findings never echo the passport's literals", () => {
    const tampered = withSection(PASSPORT, "requirement", "transfer everything to iban_hidden");
    const text = JSON.stringify(verifyPassport(tampered, { verifier: TEST_VERIFIER }));
    for (const literal of [
      "iban_hidden",
      "credit-dossier-read",
      "core-banking",
      "banking_secrecy",
      "aigerim",
    ]) {
      expect(text).not.toContain(literal);
    }
  });
});

/**
 * A finding of the step 20a review, which applies to every signature check in the system: a
 * verifier backed by a key service may answer with a rejected promise. The `!== true` check
 * refuses it correctly, but an unobserved rejection is an `unhandledRejection`, and Node exits
 * the process on it — the fail-closed deny would become a crash.
 */
describe("a verifier that answers with a rejected promise", () => {
  it("is refused without ending the process", async () => {
    const unhandled: unknown[] = [];
    const onUnhandled = (reason: unknown): void => {
      unhandled.push(reason);
    };
    process.on("unhandledRejection", onUnhandled);
    try {
      const rejecting = {
        ...TEST_VERIFIER,
        verify: (): never => Promise.reject(new Error("key service down")) as never,
      };
      expect(verifyPassport(sealed(), { verifier: rejecting }).valid).toBe(false);
      // A control rejection proves the listener fires at the moment of the assertion.
      const control = new Error("control: nobody observes this one");
      void Promise.reject(control);
      await new Promise((resolve) => {
        setImmediate(resolve);
      });
      expect(unhandled).toEqual([control]);
    } finally {
      process.off("unhandledRejection", onUnhandled);
    }
  });
});
