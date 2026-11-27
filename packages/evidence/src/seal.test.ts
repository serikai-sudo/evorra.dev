import { createHash } from "node:crypto";

import { canonicalJson, contentId } from "@mcpshield/security-ir";
import { describe, expect, it } from "vitest";

import { PASSPORT_VERSION, rootMessage, sealPassport } from "./seal";
import {
  FIXED_CLOCK,
  FIXED_INSTANT,
  northStarInput,
  RFC8032_TEST1,
  TEST_SIGNER,
  TEST_VERIFIER,
} from "./test-support";
import type { Passport, Signer } from "./types";

const INPUT = northStarInput();

function sealed(): Passport {
  const result = sealPassport(INPUT, { signer: TEST_SIGNER, clock: FIXED_CLOCK });
  if (!result.ok) {
    throw new Error(result.code);
  }
  return result.passport;
}

function sha256(text: string): string {
  return createHash("sha256").update(text, "utf8").digest("hex");
}

describe("sealPassport: the document", () => {
  it("has the sections in order, dated by the clock and addressed by the IR's content id", () => {
    const passport = sealed();
    expect(Object.keys(passport)).toEqual([
      "version",
      "requirement",
      "ir",
      "irId",
      "layers",
      "consistency",
      "attacks",
      "producedAt",
      "digests",
      "signature",
    ]);
    expect(passport.version).toBe(PASSPORT_VERSION);
    expect(passport.producedAt).toBe(FIXED_INSTANT);
    expect(passport.irId).toBe(contentId("ir", passport.ir));
    expect(passport.irId).toMatch(/^ir-[0-9a-f]{32}$/);
    expect(canonicalJson(passport.ir)).toBe(canonicalJson(INPUT.ir));
    expect(Object.keys(passport.layers)).toEqual(["cedar", "database", "network", "dataFlow"]);
    expect(passport.consistency).toEqual(INPUT.consistency);
    expect(passport.attacks).toEqual(INPUT.attacks);
  });

  it("digests every section as SHA-256 of its canonical JSON", () => {
    const passport = sealed();
    for (const section of ["requirement", "ir", "layers", "consistency", "attacks"] as const) {
      expect(passport.digests[section]).toBe(sha256(canonicalJson(passport[section])));
    }
  });

  it("signs the root over version, producedAt, irId and the digests; the signature verifies", () => {
    const passport = sealed();
    expect(passport.signature).toBeDefined();
    if (passport.signature === undefined) {
      return;
    }
    expect(passport.signature.algorithm).toBe("ed25519");
    expect(passport.signature.keyId).toBe(TEST_SIGNER.keyId);
    const message = rootMessage({
      version: passport.version,
      producedAt: passport.producedAt,
      irId: passport.irId,
      digests: passport.digests,
    });
    expect(
      TEST_VERIFIER.verify(
        message,
        new Uint8Array(Buffer.from(passport.signature.value, "base64")),
      ),
    ).toBe(true);
    expect(Buffer.from(passport.signature.value, "base64")).toHaveLength(64);
  });

  it("is deterministic and frozen, and contains no key material", () => {
    const first = sealed();
    const second = sealed();
    expect(JSON.stringify(first)).toBe(JSON.stringify(second));
    expect(Object.isFrozen(first)).toBe(true);
    expect(Object.isFrozen(first.layers.database)).toBe(true);
    const text = JSON.stringify(first);
    expect(text).not.toContain(RFC8032_TEST1.privateKey);
    expect(text).not.toContain(Buffer.from(RFC8032_TEST1.privateKey, "hex").toString("base64"));
  });
});

describe("sealPassport: refusals (fixed codes, never throws)", () => {
  const deps = { signer: TEST_SIGNER, clock: FIXED_CLOCK };

  it("refuses an input that is not plain data or not the expected shape", () => {
    const getter = Object.defineProperty({ ...INPUT }, "requirement", {
      enumerable: true,
      get: () => "x",
    });
    const trap = new Proxy(
      {},
      {
        ownKeys: () => {
          throw new Error("trap");
        },
      },
    );
    for (const bad of [
      undefined,
      null,
      "passport",
      {},
      { ...INPUT, extra: true },
      { ...INPUT, requirement: "" },
      { ...INPUT, requirement: "x".repeat(2_001) },
      { ...INPUT, requirement: "rule‮reversed" },
      { ...INPUT, layers: { ...INPUT.layers, dataFlow: undefined } },
      { ...INPUT, attacks: { ...INPUT.attacks, corpus: "weird" } },
      getter,
      trap,
    ]) {
      expect(sealPassport(bad, deps)).toEqual({ ok: false, code: "invalid_input" });
    }
  });

  it("refuses an IR that is not canonical or not valid", () => {
    const [first, ...rest] = INPUT.ir.rules;
    if (first === undefined) {
      throw new Error("no rules");
    }
    const tampered = {
      ...INPUT,
      ir: { ...INPUT.ir, rules: [{ ...first, effect: "allow" }, ...rest] },
    };
    expect(sealPassport(tampered, deps)).toEqual({ ok: false, code: "invalid_ir" });
    expect(sealPassport({ ...INPUT, ir: { version: "ir-v9" } }, deps)).toEqual({
      ok: false,
      code: "invalid_ir",
    });
  });

  it("refuses artifacts that do not prove a passing state, or that it cannot re-derive itself", () => {
    expect(
      sealPassport({ ...INPUT, consistency: { ...INPUT.consistency, fullyEnforced: false } }, deps),
    ).toEqual({ ok: false, code: "not_provable" });
    // Seal re-derives the layers and re-runs the check like a verifier: a doctored layer, a report
    // with a dropped finding, a custom corpus or a run aimed at another target never get signed.
    expect(
      sealPassport(
        {
          ...INPUT,
          layers: { ...INPUT.layers, network: { ...INPUT.layers.network, restrictions: [] } },
        },
        deps,
      ),
    ).toEqual({ ok: false, code: "not_provable" });
    expect(
      sealPassport(
        {
          ...INPUT,
          consistency: {
            ...INPUT.consistency,
            enforcement: INPUT.consistency.enforcement.map((entry) => ({
              ...entry,
              network: "partial" as const,
            })),
          },
        },
        deps,
      ),
    ).toEqual({ ok: false, code: "not_provable" });
    expect(
      sealPassport({ ...INPUT, attacks: { ...INPUT.attacks, corpus: "custom" } }, deps),
    ).toEqual({
      ok: false,
      code: "not_provable",
    });
    expect(
      sealPassport(
        {
          ...INPUT,
          attacks: {
            ...INPUT.attacks,
            target: { ...INPUT.attacks.target, cedarDigest: "0".repeat(64) },
          },
        },
        deps,
      ),
    ).toEqual({ ok: false, code: "not_provable" });
    expect(
      sealPassport({ ...INPUT, consistency: { ...INPUT.consistency, consistent: false } }, deps),
    ).toEqual({ ok: false, code: "not_provable" });
    expect(sealPassport({ ...INPUT, attacks: { ...INPUT.attacks, passed: false } }, deps)).toEqual({
      ok: false,
      code: "not_provable",
    });
  });

  it("refuses a broken clock, a failing signer and a signer that is not Ed25519", () => {
    expect(
      sealPassport(INPUT, { signer: TEST_SIGNER, clock: { now: () => new Date(Number.NaN) } }),
    ).toEqual({ ok: false, code: "invalid_clock" });
    const throwing: Signer = {
      algorithm: "ed25519",
      keyId: TEST_SIGNER.keyId,
      sign: () => {
        throw new Error("hsm offline");
      },
    };
    expect(sealPassport(INPUT, { signer: throwing, clock: FIXED_CLOCK })).toEqual({
      ok: false,
      code: "signing_failed",
    });
    const short: Signer = { ...TEST_SIGNER, sign: () => new Uint8Array(63) };
    expect(sealPassport(INPUT, { signer: short, clock: FIXED_CLOCK })).toEqual({
      ok: false,
      code: "signing_failed",
    });
    const odd: Signer = { ...TEST_SIGNER, keyId: "not-a-key-id" };
    expect(sealPassport(INPUT, { signer: odd, clock: FIXED_CLOCK })).toEqual({
      ok: false,
      code: "signing_failed",
    });
  });
});
