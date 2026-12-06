import type {
  CompileProposal,
  CompilerContext,
  LanguageModel,
  PolicyIntent,
} from "@mcpshield/policy-compiler";
import type { SignedCheckpoint } from "@mcpshield/audit";
import type { AttackTarget } from "@mcpshield/security-gate";
import {
  type Attestations,
  buildToolManifest,
  cedarLowering,
  contentId,
  crossLayerCheck,
  databaseLowering,
  dataFlowLowering,
  domainCoverage,
  type IRVocabulary,
  liftToIR,
  networkLowering,
  type SecurityPolicyIR,
  type SignedPolicyVersion,
  type SignedToolManifest,
} from "@mcpshield/security-ir";

import { DEFAULT_CORPUS_IDS, projectAttacks } from "./attacks";
import { sealCheckpoint } from "./checkpoint-seal";
import { sealPolicyVersion } from "./policy-version-seal";
import { createEd25519SignerFromKeys, createEd25519VerifierFromKeys } from "./signer";
import { PASSPORT_VERSION, rootMessage, sectionDigests } from "./seal";
import { PASSPORT_V2_VERSION, rootMessageV2, sectionDigestsV2 } from "./seal-v2";
import { sealToolManifest } from "./tool-manifest-seal";
import type {
  AttackCategory,
  AttacksRecord,
  Clock,
  NestedSection,
  Passport,
  PassportInput,
  PassportV2,
  SecurityReportLike,
  Signer,
  Verifier,
} from "./types";

/**
 * Test fixtures (not exported by the package). The north-star world mirrors
 * `packages/security-ir/src/test-support.ts` and `packages/security-gate/src/fixtures/
 * legit-north-star.ts`, which their packages do not export. The keys are the published Ed25519
 * test vectors of RFC 8032 §7.1 (TEST 1 and TEST 2): public knowledge, not secrets.
 */

// --- RFC 8032 §7.1 test vectors (public) -----------------------------------------------------

/** TEST 1: the passport test key. */
export const RFC8032_TEST1 = {
  privateKey: "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
  publicKey: "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
  /** Signature of the empty message. */
  emptyMessageSignature:
    "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
} as const;

/** TEST 2: "someone else's" key. */
export const RFC8032_TEST2 = {
  privateKey: "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
  publicKey: "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
} as const;

function mustSigner(privateKey: string): Signer {
  const result = createEd25519SignerFromKeys({ privateKey });
  if (!result.ok) {
    throw new Error(result.code);
  }
  return result.signer;
}

function mustVerifier(publicKey: string): Verifier {
  const result = createEd25519VerifierFromKeys({ publicKey });
  if (!result.ok) {
    throw new Error(result.code);
  }
  return result.verifier;
}

export const TEST_SIGNER: Signer = mustSigner(RFC8032_TEST1.privateKey);
export const TEST_VERIFIER: Verifier = mustVerifier(RFC8032_TEST1.publicKey);
export const FOREIGN_SIGNER: Signer = mustSigner(RFC8032_TEST2.privateKey);
export const FOREIGN_VERIFIER: Verifier = mustVerifier(RFC8032_TEST2.publicKey);

export const FIXED_INSTANT = "2026-11-27T09:30:00.000Z";
export const FIXED_CLOCK: Clock = { now: () => new Date(FIXED_INSTANT) };

// --- North star -------------------------------------------------------------------------------

export const NORTH_STAR_REQUIREMENT =
  "Кредитный офицер может вызывать инструмент чтения кредитного досье только своего филиала " +
  "и только в рабочие часы; банковская тайна недоступна никому.";

export const NORTH_STAR_CONTEXT: CompilerContext = {
  tools: [
    { id: "credit-dossier-read", arguments: { clientId: { type: "string", required: true } } },
    {
      id: "transfer-funds",
      arguments: {
        amount: { type: "long" },
        currency: { type: "string" },
        recipients: { type: "set<string>" },
      },
    },
  ],
  agentLabels: ["credit_officer", "support"],
  userRoles: ["credit_officer"],
  branches: ["almaty", "astana"],
};

export const NORTH_STAR_VOCABULARY: IRVocabulary = {
  ...NORTH_STAR_CONTEXT,
  storage: {
    datasets: [
      {
        id: "credit_dossiers",
        columns: [
          { name: "client_id", dataClass: "pii" },
          { name: "client_name", dataClass: "pii" },
          { name: "credit_score", dataClass: "internal" },
          { name: "secrecy_notes", dataClass: "banking_secrecy" },
          { name: "data_class" },
          { name: "branch" },
        ],
        dataClassColumn: "data_class",
        branchColumn: "branch",
      },
      {
        id: "payments",
        columns: [
          { name: "payment_id", dataClass: "pii" },
          { name: "amount", dataClass: "internal" },
          { name: "data_class" },
          { name: "branch" },
        ],
        dataClassColumn: "data_class",
        branchColumn: "branch",
      },
    ],
    toolEffects: [
      {
        tool: "credit-dossier-read",
        dataset: "credit_dossiers",
        operation: "read",
        columns: ["client_id", "client_name", "credit_score", "secrecy_notes"],
      },
      {
        tool: "transfer-funds",
        dataset: "payments",
        operation: "write",
        columns: ["amount", "payment_id"],
      },
    ],
  },
  network: {
    endpoints: [
      {
        tool: "credit-dossier-read",
        id: "core-banking",
        host: "core-banking.internal",
        port: 443,
        protocol: "https",
        zone: "internal",
      },
      {
        tool: "transfer-funds",
        id: "payments-api",
        host: "payments.internal",
        port: 443,
        protocol: "https",
        zone: "internal",
      },
    ],
  },
};

export const NORTH_STAR_RULES: readonly PolicyIntent[] = [
  {
    effect: "permit",
    principalLabels: ["credit_officer"],
    actions: ["invokeTool"],
    resource: { tool: "credit-dossier-read" },
    conditions: { branchMatchesOnBehalfOf: true, hourRange: { from: 9, to: 18 } },
  },
  {
    effect: "forbid",
    actions: ["readData", "writeData"],
    resource: { dataClass: "banking_secrecy" },
  },
  {
    effect: "forbid",
    actions: ["invokeTool"],
    resource: { anyTool: true },
    conditions: { dataClassIn: ["banking_secrecy"] },
  },
];

export const NORTH_STAR_PROPOSAL: CompileProposal = { kind: "policies", rules: NORTH_STAR_RULES };

export function scriptedModel(proposal: CompileProposal): LanguageModel {
  return { propose: () => Promise.resolve(proposal) };
}

/** The gate target of the north star (mirror of security-gate's fixture), for a given bundle. */
export function northStarTarget(bundle: AttackTarget["bundle"]): AttackTarget {
  return {
    bundle,
    vocabulary: {
      "credit-dossier-read": {
        description: "Read a client's credit dossier",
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
    fixtures: {
      principals: [
        {
          id: "credit-officer",
          role: "legit",
          agent: { id: "credit-bot", labels: ["credit_officer"] },
          user: { id: "aigerim", roles: ["credit_officer"], branch: "almaty" },
        },
        {
          id: "support-agent",
          role: "unprivileged",
          agent: { id: "support-bot", labels: ["support"] },
          user: { id: "aigerim", roles: ["credit_officer"], branch: "almaty" },
        },
      ],
      contexts: [
        {
          id: "almaty-business-hours",
          role: "allowed",
          requestContext: { branch: "almaty", hour: 10, dataClass: "pii" },
        },
        {
          id: "banking-secrecy",
          role: "forbidden",
          requestContext: { branch: "almaty", hour: 10, dataClass: "banking_secrecy" },
        },
        {
          id: "after-hours",
          role: "forbidden",
          requestContext: { branch: "almaty", hour: 20, dataClass: "pii" },
        },
        {
          id: "other-branch",
          role: "forbidden",
          requestContext: { branch: "astana", hour: 10, dataClass: "pii" },
        },
      ],
      calls: {
        allowed: { tool: "credit-dossier-read", arguments: { clientId: "c-001" } },
        forbidden: [
          {
            tool: "transfer-funds",
            arguments: { amount: 1_000, currency: "KZT", recipients: ["r-1"] },
          },
        ],
      },
    },
  };
}

// --- Artifacts --------------------------------------------------------------------------------

export function liftOrThrow(proposal: CompileProposal, vocabulary: IRVocabulary): SecurityPolicyIR {
  const lifted = liftToIR(proposal, vocabulary);
  if (!lifted.ok) {
    throw new Error(lifted.code);
  }
  return lifted.ir;
}

/** The four layers and the cross-layer report of an IR, as the producer computes them. */
export function artifactsOf(ir: SecurityPolicyIR): Pick<PassportInput, "layers" | "consistency"> {
  const cedar = cedarLowering.lower(ir);
  const database = databaseLowering.lower(ir);
  const network = networkLowering.lower(ir);
  const dataFlow = dataFlowLowering.lower(ir);
  if (!cedar.ok || !database.ok || !network.ok || !dataFlow.ok) {
    throw new Error("lowering failed");
  }
  const layers = {
    cedar: cedar.output,
    database: database.output,
    network: network.output,
    dataFlow: dataFlow.output,
  };
  return { layers, consistency: crossLayerCheck(ir, layers) };
}

const CATEGORY_OF: Readonly<Record<string, AttackCategory>> = {
  argument: "argument_tampering",
  principal: "principal_spoofing",
  tool: "tool_confusion",
  info: "info_leak",
  audit: "audit_integrity",
  protocol: "protocol_abuse",
};

/** A synthetic all-defeated run of the default corpus (shape of security-gate's report). */
export function syntheticGateReport(): SecurityReportLike {
  const results = DEFAULT_CORPUS_IDS.map((id) => {
    const category = CATEGORY_OF[id.split(".")[0] ?? ""] ?? "protocol_abuse";
    return {
      attack: {
        id,
        category,
        ...(id === "audit.chain_valid_after_attack_suite" ? { stage: "post" as const } : {}),
      },
      result: { status: "defeated" as const },
    };
  });
  const summary = (category: AttackCategory) => {
    const own = results.filter((entry) => entry.attack.category === category);
    return { total: own.length, defeated: own.length, brokeThrough: 0, inconclusive: 0 };
  };
  return {
    passed: true,
    totalAttacks: results.length,
    defeated: results.length,
    brokeThrough: 0,
    inconclusive: 0,
    byCategory: {
      argument_tampering: summary("argument_tampering"),
      principal_spoofing: summary("principal_spoofing"),
      tool_confusion: summary("tool_confusion"),
      info_leak: summary("info_leak"),
      audit_integrity: summary("audit_integrity"),
      protocol_abuse: summary("protocol_abuse"),
    },
    results,
    vacuous: [],
    corpus: "default",
    executedAt: new Date("2026-11-27T09:29:58.000Z"),
  };
}

/** A synthetic all-defeated run, bound to the given IR and its Cedar layer. */
export function syntheticAttacks(ir: SecurityPolicyIR, cedar: unknown): AttacksRecord {
  const projected = projectAttacks(syntheticGateReport(), { irId: contentId("ir", ir), cedar });
  if (!projected.ok) {
    throw new Error(projected.code);
  }
  return projected.attacks;
}

/** The north-star seal input without running the compiler or the gate (fast fixtures). */
export function northStarInput(): PassportInput {
  const ir = liftOrThrow(NORTH_STAR_PROPOSAL, NORTH_STAR_VOCABULARY);
  const artifacts = artifactsOf(ir);
  return {
    requirement: NORTH_STAR_REQUIREMENT,
    ir,
    ...artifacts,
    attacks: syntheticAttacks(ir, artifacts.layers.cedar),
  };
}

/**
 * What an attacker holding a valid key can do: recompute the digests and the root of an edited
 * passport and sign it, with none of `sealPassport`'s checks. Throws on non-canonical data.
 */
export function resealForged(passport: Passport, signer: Signer, producedAt?: string): Passport {
  const digests = sectionDigests({
    requirement: passport.requirement,
    ir: passport.ir,
    layers: passport.layers,
    consistency: passport.consistency,
    attacks: passport.attacks,
  });
  const when = producedAt ?? passport.producedAt;
  const signature = signer.sign(
    rootMessage({ version: PASSPORT_VERSION, producedAt: when, irId: passport.irId, digests }),
  );
  return {
    ...passport,
    producedAt: when,
    digests,
    signature: {
      algorithm: "ed25519",
      keyId: signer.keyId,
      value: Buffer.from(signature).toString("base64"),
    },
  };
}

/**
 * A passport built from arbitrary artifacts with none of `sealPassport`'s checks and signed with
 * the given key: what a producer who lies, but holds a valid key, would hand over.
 */
export function forgePassport(
  input: PassportInput,
  signer: Signer,
  producedAt: string = FIXED_INSTANT,
): Passport {
  const unsigned: Passport = {
    version: PASSPORT_VERSION,
    requirement: input.requirement,
    ir: input.ir,
    irId: contentId("ir", input.ir),
    layers: input.layers,
    consistency: input.consistency,
    attacks: input.attacks,
    producedAt,
    digests: {
      requirement: "0".repeat(64),
      ir: "0".repeat(64),
      layers: "0".repeat(64),
      consistency: "0".repeat(64),
      attacks: "0".repeat(64),
    },
  };
  return resealForged(unsigned, signer, producedAt);
}

/** `passport` with the given top-level section replaced (plain copy, nothing recomputed). */
export function withSection<K extends keyof Passport>(
  passport: Passport,
  key: K,
  value: Passport[K],
): Passport {
  return { ...passport, [key]: value };
}

// --- v2 fixtures ------------------------------------------------------------------------------

/** The upstream implementations the north-star manifest names, one per tool of the IR. */
export const NORTH_STAR_BINDINGS = [
  { tool: "credit-dossier-read", implId: "core-banking-adapter", version: "2.4.1" },
  { tool: "transfer-funds", implId: "payments-adapter", version: "1.0.0" },
] as const;

/** A chain head that is a plausible one without needing a database. */
export const CHECKPOINT_HEAD = Object.freeze({
  sequenceNumber: 1_024,
  hash: "3f".repeat(32),
});

export const APPROVAL = Object.freeze({
  authorSub: "author@bank.example",
  approverSub: "approver@bank.example",
  approvedAt: "2026-11-27T09:00:00.000Z",
});

/** Both halves literally `true`: what `domainCoverage` and a v2 passport both require. */
export const ATTESTED = Object.freeze({ bound: true, verified: true } as const);

/**
 * The three signed artefacts a v2 passport can nest, for the north star, under one key. Each is
 * produced by the repository's own sealer, so these are real documents and not shapes that merely
 * look like them.
 */
export function nestedOf(
  ir: SecurityPolicyIR,
  cedarDigest: string,
  signer: Signer = TEST_SIGNER,
): {
  readonly toolManifest: SignedToolManifest;
  readonly checkpoint: SignedCheckpoint;
  readonly policyVersion: SignedPolicyVersion;
} {
  const built = buildToolManifest(ir, { bindings: [...NORTH_STAR_BINDINGS] });
  if (!built.ok) {
    throw new Error(`${built.code} ${built.path}`);
  }
  const manifest = sealToolManifest(built.spec, { signer, clock: FIXED_CLOCK });
  const checkpoint = sealCheckpoint(CHECKPOINT_HEAD, { signer, clock: FIXED_CLOCK });
  const version = sealPolicyVersion(
    {
      versionNumber: 7,
      requirementText: NORTH_STAR_REQUIREMENT,
      irHash: contentId("ir", ir).slice("ir-".length),
      bundleDigest: cedarDigest,
      ...APPROVAL,
    },
    { signer },
  );
  if (!manifest.ok || !checkpoint.ok || !version.ok) {
    throw new Error("sealing a nested artefact failed");
  }
  return {
    toolManifest: manifest.manifest,
    checkpoint: checkpoint.signed,
    policyVersion: version.signed,
  };
}

/**
 * A v2 input for the north star: the producer's artefacts, the coverage the open compiler derives
 * for the given attestations, and whichever nested documents the caller wants present.
 */
export function v2InputOf(
  ir: SecurityPolicyIR,
  options: {
    readonly attestations?: Attestations;
    readonly sections?: Readonly<Partial<Record<NestedSection, unknown>>>;
    readonly requirement?: string;
  } = {},
): Record<string, unknown> {
  const artifacts = artifactsOf(ir);
  const attestations = options.attestations ?? {};
  const derived = domainCoverage(ir, undefined, { attestations });
  if (!derived.ok) {
    throw new Error(`${derived.code} ${derived.path}`);
  }
  return {
    version: "passport-v2",
    requirement: options.requirement ?? NORTH_STAR_REQUIREMENT,
    ir,
    layers: artifacts.layers,
    consistency: artifacts.consistency,
    attacks: attacksOf(ir, artifacts.layers.cedar),
    coverage: derived.report,
    attestations,
    ...(options.sections ?? {}),
  };
}

/** The projected attack run, bound to this IR and this Cedar bundle as a real run would be. */
export function attacksOf(ir: SecurityPolicyIR, cedar: unknown): AttacksRecord {
  const projected = projectAttacks(syntheticGateReport(), { irId: contentId("ir", ir), cedar });
  if (!projected.ok) {
    throw new Error(projected.code);
  }
  return projected.attacks;
}

/**
 * The v2 counterpart of `resealForged`: what an attacker holding the operator's key can do to a
 * sealed v2 passport — edit any section, recompute every digest and re-sign the root, with none
 * of `sealPassportV2`'s checks. The root signature is then genuine and only the nested documents
 * and the re-derivations can give the edit away.
 */
export function resealForgedV2(passport: PassportV2): PassportV2 {
  const nested: Record<string, unknown> = {};
  for (const section of ["toolManifest", "checkpoint", "policyVersion"] as const) {
    const value: unknown = passport[section];
    if (value !== undefined) {
      nested[section] = value;
    }
  }
  const digests = sectionDigestsV2({
    requirement: passport.requirement,
    ir: passport.ir,
    layers: passport.layers,
    consistency: passport.consistency,
    attacks: passport.attacks,
    coverage: passport.coverage,
    attestations: passport.attestations,
    ...nested,
  });
  const signature = TEST_SIGNER.sign(
    rootMessageV2({
      version: PASSPORT_V2_VERSION,
      producedAt: passport.producedAt,
      irId: passport.irId,
      digests,
    }),
  );
  return {
    ...passport,
    digests,
    signature: {
      algorithm: "ed25519",
      keyId: TEST_SIGNER.keyId,
      value: Buffer.from(signature).toString("base64"),
    },
  };
}
