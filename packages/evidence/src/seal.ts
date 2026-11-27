import { createHash } from "node:crypto";

import {
  canonicalJson,
  cedarLowering,
  contentId,
  crossLayerCheck,
  databaseLowering,
  dataFlowLowering,
  networkLowering,
  type SecurityPolicyIR,
  validateIR,
} from "@mcpshield/security-ir";
import { z } from "zod";

import {
  attacksRecordSchema,
  cedarDigestOf,
  checkAttackBinding,
  checkAttacks,
  isStrictIsoInstant,
} from "./attacks";
import { freezeDeep, isSafeText, snapshotPlain } from "./snapshot";
import type {
  Clock,
  LayerKey,
  Passport,
  PassportDigests,
  PassportSection,
  SealResult,
  Signer,
} from "./types";

/**
 * Sealing: the producer's artifacts become one canonical, dated, signed document. The root
 * message under the signature is a domain prefix plus the canonical JSON of
 * `{ version, producedAt, irId, digests }`, where each digest is SHA-256 over the canonical JSON
 * of a section; the IR is thereby bound by 256 bits (the 128-bit content address stays for the
 * independent address check in verify). Before signing, seal performs the same re-derivation a
 * verifier will, so it never signs a passport that would not verify. Never throws.
 */

export const PASSPORT_VERSION = "passport-v1";
/** Domain separation: a passport key signs nothing that could be mistaken for another protocol. */
export const ROOT_DOMAIN = "mcpshield-evidence/passport-v1\n";
export const LAYER_KEYS = [
  "cedar",
  "database",
  "network",
  "dataFlow",
] as const satisfies readonly LayerKey[];
export const PASSPORT_SECTIONS = [
  "requirement",
  "ir",
  "layers",
  "consistency",
  "attacks",
] as const satisfies readonly PassportSection[];
export const MAX_REQUIREMENT_LENGTH = 2_000;

// --- Schemas ----------------------------------------------------------------------------------

type JsonValue =
  null | boolean | number | string | readonly JsonValue[] | { readonly [key: string]: JsonValue };

/** Plain JSON data (the snapshot already bounded depth and size). */
export const jsonValueSchema: z.ZodType<JsonValue> = z.lazy(() =>
  z.union([
    z.null(),
    z.boolean(),
    z.int().min(Number.MIN_SAFE_INTEGER).max(Number.MAX_SAFE_INTEGER),
    z.string().max(1_048_576),
    z.array(jsonValueSchema).max(65_536),
    z.record(z.string().max(1_024), jsonValueSchema),
  ]),
);

const text = z
  .string()
  .min(1)
  .max(256)
  .refine((value) => isSafeText(value, false));
const level = z.enum(["full", "partial", "none", "not_applicable"]);

export const requirementSchema = z
  .string()
  .min(1)
  .max(MAX_REQUIREMENT_LENGTH)
  .refine((value) => isSafeText(value, true));

export const layersSchema = z.strictObject({
  cedar: z.strictObject({
    policies: z.record(z.string().min(1).max(128), z.string().max(65_536)),
    schema: z.string().max(1_048_576),
  }),
  database: jsonValueSchema,
  network: jsonValueSchema,
  dataFlow: jsonValueSchema,
});

export const consistencySchema = z.strictObject({
  consistent: z.boolean(),
  fullyEnforced: z.boolean(),
  findings: z
    .array(
      z.strictObject({
        code: text,
        layer: text,
        ruleIds: z.array(text).max(4_096),
        path: text,
        detail: text,
      }),
    )
    .max(16_384),
  enforcement: z
    .array(
      z.strictObject({
        ruleId: text,
        cedar: z.literal("full"),
        database: level,
        network: level,
        dataFlow: level,
      }),
    )
    .max(4_096),
});

const inputSchema = z.strictObject({
  requirement: requirementSchema,
  ir: z.unknown(),
  layers: layersSchema,
  consistency: consistencySchema,
  attacks: attacksRecordSchema,
});

// --- Digests ----------------------------------------------------------------------------------

export function sha256Hex(text: string): string {
  return createHash("sha256").update(text, "utf8").digest("hex");
}

/** SHA-256 of the canonical JSON of each section. Throws CanonicalError on non-plain data. */
export function sectionDigests(
  sections: Readonly<Record<PassportSection, unknown>>,
): PassportDigests {
  return {
    requirement: sha256Hex(canonicalJson(sections.requirement)),
    ir: sha256Hex(canonicalJson(sections.ir)),
    layers: sha256Hex(canonicalJson(sections.layers)),
    consistency: sha256Hex(canonicalJson(sections.consistency)),
    attacks: sha256Hex(canonicalJson(sections.attacks)),
  };
}

/** The bytes under the signature. */
export function rootMessage(core: {
  readonly version: string;
  readonly producedAt: string;
  readonly irId: string;
  readonly digests: PassportDigests;
}): Uint8Array {
  return new Uint8Array(
    Buffer.from(
      ROOT_DOMAIN +
        canonicalJson({
          version: core.version,
          producedAt: core.producedAt,
          irId: core.irId,
          digests: core.digests,
        }),
      "utf8",
    ),
  );
}

// --- Re-derivation (shared with verify) --------------------------------------------------------

export type Rederived = {
  readonly layers: Partial<Record<LayerKey, unknown>>;
  readonly failed: readonly LayerKey[];
};

/** The four layers lowered from an IR with the open compiler; the names of lowerings that refused. */
export function rederiveLayers(ir: SecurityPolicyIR): Rederived {
  const lowerings = {
    cedar: cedarLowering,
    database: databaseLowering,
    network: networkLowering,
    dataFlow: dataFlowLowering,
  } as const;
  const layers: Partial<Record<LayerKey, unknown>> = {};
  const failed: LayerKey[] = [];
  for (const key of LAYER_KEYS) {
    const result = lowerings[key].lower(ir);
    if (result.ok) {
      layers[key] = result.output;
    } else {
      failed.push(key);
    }
  }
  return { layers, failed };
}

export function sameCanonical(left: unknown, right: unknown): boolean {
  try {
    return canonicalJson(left) === canonicalJson(right);
  } catch {
    return false;
  }
}

// --- Seal -------------------------------------------------------------------------------------

const KEY_ID = /^[0-9a-f]{32}$/;

/** Seals the producer's artifacts into a signed passport. Never throws. */
export function sealPassport(
  input: unknown,
  deps: { readonly signer: Signer; readonly clock: Clock },
): SealResult {
  try {
    const snapshot = snapshotPlain(input);
    if (!snapshot.ok) {
      return { ok: false, code: "invalid_input" };
    }
    const parsed = inputSchema.safeParse(snapshot.value);
    if (!parsed.success) {
      return { ok: false, code: "invalid_input" };
    }
    const validated = validateIR(parsed.data.ir);
    if (!validated.ok) {
      return { ok: false, code: "invalid_ir" };
    }
    const { requirement, layers, consistency, attacks } = parsed.data;
    const ir = validated.ir;
    const irId = contentId("ir", ir);

    // The artifacts must be what a verifier will re-derive, and must prove a passing state.
    if (!consistency.consistent || !consistency.fullyEnforced || !attacks.passed) {
      return { ok: false, code: "not_provable" };
    }
    const rederived = rederiveLayers(ir);
    if (
      rederived.failed.length > 0 ||
      LAYER_KEYS.some((key) => !sameCanonical(rederived.layers[key], layers[key]))
    ) {
      return { ok: false, code: "not_provable" };
    }
    const report = crossLayerCheck(ir, rederived.layers);
    if (!report.consistent || !report.fullyEnforced || !sameCanonical(report, consistency)) {
      return { ok: false, code: "not_provable" };
    }
    const binding = { irId, cedarDigest: cedarDigestOf(rederived.layers.cedar) };
    if (checkAttacks(attacks).length > 0 || checkAttackBinding(attacks, binding).length > 0) {
      return { ok: false, code: "not_provable" };
    }

    const now = deps.clock.now();
    if (!(now instanceof Date) || !Number.isFinite(now.getTime())) {
      return { ok: false, code: "invalid_clock" };
    }
    const producedAt = now.toISOString();
    if (!isStrictIsoInstant(producedAt)) {
      return { ok: false, code: "invalid_clock" };
    }
    let digests: PassportDigests;
    try {
      digests = sectionDigests({ requirement, ir, layers, consistency, attacks });
    } catch {
      return { ok: false, code: "non_canonicalizable" };
    }
    if (!KEY_ID.test(deps.signer.keyId)) {
      return { ok: false, code: "signing_failed" };
    }
    let signature: Uint8Array;
    try {
      signature = deps.signer.sign(
        rootMessage({ version: PASSPORT_VERSION, producedAt, irId, digests }),
      );
    } catch {
      return { ok: false, code: "signing_failed" };
    }
    if (!(signature instanceof Uint8Array) || signature.length !== 64) {
      return { ok: false, code: "signing_failed" };
    }
    const passport: Passport = {
      version: PASSPORT_VERSION,
      requirement,
      ir,
      irId,
      layers: layers as Passport["layers"],
      consistency: consistency as Passport["consistency"],
      attacks,
      producedAt,
      digests,
      signature: {
        algorithm: "ed25519",
        keyId: deps.signer.keyId,
        value: Buffer.from(signature).toString("base64"),
      },
    };
    return { ok: true, passport: freezeDeep(passport) };
  } catch {
    return { ok: false, code: "invalid_input" };
  }
}
