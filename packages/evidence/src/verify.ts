import { contentId, crossLayerCheck, drainThenable, validateIR } from "@mcpshield/security-ir";
import { z } from "zod";

import {
  attacksRecordSchema,
  cedarDigestOf,
  checkAttackBinding,
  checkAttacks,
  isStrictIsoInstant,
} from "./attacks";
import {
  consistencySchema,
  LAYER_KEYS,
  layersSchema,
  PASSPORT_SECTIONS,
  PASSPORT_VERSION,
  rederiveLayers,
  requirementSchema,
  rootMessage,
  sameCanonical,
  sectionDigests,
} from "./seal";
import { snapshotPlain } from "./snapshot";
import type { Failure, PassportDigests, Verifier, VerifyReport } from "./types";

/**
 * Proof-carrying verification. The verifier trusts nothing the producer recorded: it checks the
 * signature over a root it recomputes from the sections, recomputes the IR's content address,
 * re-derives the four layers from the IR with the open compiler, re-runs the cross-layer check
 * and compares each result with what the passport claims. Deny-by-default: one failure makes the
 * passport invalid; after the schema check every independent failure is reported. Never throws.
 */

const HEX_64 = /^[0-9a-f]{64}$/;
const BASE64_64_BYTES = /^[A-Za-z0-9+/]{86}==$/;

const digestsSchema = z.strictObject({
  requirement: z.string().regex(HEX_64),
  ir: z.string().regex(HEX_64),
  layers: z.string().regex(HEX_64),
  consistency: z.string().regex(HEX_64),
  attacks: z.string().regex(HEX_64),
});

const passportSchema = z.strictObject({
  version: z.literal(PASSPORT_VERSION),
  requirement: requirementSchema,
  ir: z.unknown(),
  irId: z.string().regex(/^ir-[0-9a-f]{32}$/),
  layers: layersSchema,
  consistency: consistencySchema,
  attacks: attacksRecordSchema,
  producedAt: z.string().refine(isStrictIsoInstant),
  digests: digestsSchema,
  signature: z
    .strictObject({
      algorithm: z.literal("ed25519"),
      keyId: z.string().regex(/^[0-9a-f]{32}$/),
      value: z.string().regex(BASE64_64_BYTES),
    })
    .exactOptional(),
});

/** The 64 signature bytes, only if `value` is their one canonical base64 spelling. */
function decodeSignature(value: string): Uint8Array | undefined {
  const bytes = Buffer.from(value, "base64");
  return bytes.length === 64 && bytes.toString("base64") === value
    ? new Uint8Array(bytes)
    : undefined;
}

/** Verifies a passport against the IR it carries and the given public key. Never throws. */
export function verifyPassport(
  input: unknown,
  deps: { readonly verifier: Verifier },
): VerifyReport {
  const failures: Failure[] = [];
  const fail = (code: Failure["code"], detail: string): void => {
    failures.push({ code, detail });
  };
  try {
    const snapshot = snapshotPlain(input);
    if (!snapshot.ok) {
      return { valid: false, failures: [{ code: "invalid_passport", detail: "not_plain_data" }] };
    }
    const parsed = passportSchema.safeParse(snapshot.value);
    if (!parsed.success) {
      return { valid: false, failures: [{ code: "invalid_passport", detail: "schema" }] };
    }
    const passport = parsed.data;

    // (2) Signature over the root recomputed from the sections: tampering a section breaks it.
    let recomputed: PassportDigests | undefined;
    try {
      recomputed = sectionDigests({
        requirement: passport.requirement,
        ir: passport.ir,
        layers: passport.layers,
        consistency: passport.consistency,
        attacks: passport.attacks,
      });
    } catch {
      fail("invalid_passport", "non_canonicalizable");
    }
    if (passport.signature === undefined) {
      fail("unsigned", "signature");
    } else if (recomputed !== undefined) {
      const message = rootMessage({
        version: passport.version,
        producedAt: passport.producedAt,
        irId: passport.irId,
        digests: recomputed,
      });
      const signature = decodeSignature(passport.signature.value);
      // The port's answer is read as `unknown`: a truthy non-boolean from a sloppy verifier is no acceptance.
      const answer: unknown =
        signature !== undefined && passport.signature.keyId === deps.verifier.keyId
          ? deps.verifier.verify(message, signature)
          : false;
      // A rejected promise nobody observes exits the process, which would turn a deny into a
      // crash; the answer is discarded either way, since only a literal `true` is an acceptance.
      drainThenable(answer);
      if (answer !== true) {
        fail("bad_signature", "signature");
      }
    }

    // (3) The IR is canonical and its content address is the recorded one.
    const validated = validateIR(passport.ir);
    if (!validated.ok) {
      fail("invalid_ir", "ir");
    } else {
      const ir = validated.ir;
      if (!sameCanonical(ir, passport.ir)) {
        fail("invalid_ir", "not_canonical");
      }
      const irId = contentId("ir", ir);
      if (irId !== passport.irId) {
        fail("ir_address_mismatch", "irId");
      }

      // (4) Re-derive every layer with the open compiler and compare with what was recorded.
      const { layers, failed } = rederiveLayers(ir);
      for (const key of LAYER_KEYS) {
        if (failed.includes(key) || !sameCanonical(layers[key], passport.layers[key])) {
          fail(`layer_mismatch:${key}`, key);
        }
      }

      // (5) Re-run the cross-layer check on the re-derived layers.
      if (failed.length === 0) {
        const report = crossLayerCheck(ir, layers);
        if (!sameCanonical(report, passport.consistency)) {
          fail("consistency_mismatch", "consistency");
        }
        if (!report.consistent) {
          fail("not_consistent", "consistency");
        }
        if (!report.fullyEnforced) {
          fail("not_fully_enforced", "consistency");
        }
        // (7b) The recorded run must have been aimed at this IR and this Cedar bundle.
        failures.push(
          ...checkAttackBinding(passport.attacks, {
            irId,
            cedarDigest: cedarDigestOf(layers.cedar),
          }),
        );
      } else {
        fail("not_consistent", "lowering_failed");
      }
    }

    // (6) Recorded digests against recomputed ones.
    if (recomputed !== undefined) {
      for (const section of PASSPORT_SECTIONS) {
        if (recomputed[section] !== passport.digests[section]) {
          fail("digest_mismatch", section);
        }
      }
    }

    // (7) The recorded attack run is exactly the default corpus, all defeated, none vacuous.
    failures.push(...checkAttacks(passport.attacks));

    const unique = [
      ...new Map(
        failures.map((failure) => [`${failure.code}\u0000${failure.detail}`, failure]),
      ).values(),
    ];
    return { valid: unique.length === 0, failures: unique };
  } catch {
    return { valid: false, failures: [{ code: "verify_error", detail: "exception" }] };
  }
}
