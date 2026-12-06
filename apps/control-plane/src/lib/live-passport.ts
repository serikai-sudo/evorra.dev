import { readLatestSignedCheckpoint, type SignedCheckpoint } from "@mcpshield/audit";
import {
  exportPassport,
  projectAttacks,
  sealPassportV2,
  type PassportV2,
} from "@mcpshield/evidence";
import { createSecurityGate, type SecurityGate } from "@mcpshield/security-gate";
import {
  type Attestations,
  cedarLowering,
  contentId,
  crossLayerCheck,
  databaseLowering,
  dataFlowLowering,
  domainCoverage,
  networkLowering,
  type SecurityPolicyIR,
  type SignedPolicyVersion,
} from "@mcpshield/security-ir";

import { sampleTarget } from "./compile";
import { VOCABULARY } from "./fixtures";
import { attestationsOf } from "./live-coverage";
import { getLiveMcpServer, type LiveMcpServer } from "./mcp-server";
import { bareIrHash } from "./policies";
import { readSignedPolicyVersion } from "./policy-register";
import { workspaceState } from "./workspace-context";

/**
 * The live deployment's Evidence Passport, version 2: one signed file carrying the requirement,
 * its IR, the four lowered layers, the cross-layer report, a real 20-attack run, the coverage of
 * the 25 domains, and the signed documents that back the attestations it records.
 *
 * Everything comes from the running composition — the same IR, the same Cedar bundle and the same
 * signed tool manifest the factory bound at start-up — so what the passport describes is the
 * server that is actually serving, not a second construction that happens to look like it.
 *
 * Two things this module is careful about:
 *
 *   - **An attestation follows its document, not the process.** Step 5.0 reported
 *     `auditIntegrity` because the checkpoint writer was running, and noted in the same breath
 *     that the first tick might not have happened yet. A v2 passport can tell the difference, so
 *     the attestation is recorded only when a signed checkpoint is actually in hand. Without one
 *     the passport says nothing about domain 22 rather than claiming it.
 *   - **`controlPlaneIntegrity` follows the register.** The section is present, and domain 20
 *     reads `enforced`, exactly when a second operator has approved the policy this server is
 *     enforcing and that approval's signature verifies. Nothing else turns it on: not a login,
 *     not a role check, not the existence of the register.
 *
 * Building one runs the real security gate, which is seconds of work, so it is on demand and
 * one at a time.
 */

export type PassportUnavailable =
  /** There is no live server to describe. */
  | "unavailable"
  | "lowering_failed"
  | "gate_failed"
  | "attacks_invalid"
  | "coverage_failed"
  /** The composition's own artefacts did not satisfy the seal's pre-checks. */
  | "seal_refused"
  | "build_failed";

export type LivePassportResult =
  | { readonly ok: true; readonly passport: PassportV2 }
  | { readonly ok: false; readonly code: PassportUnavailable };

export type LivePassportDeps = {
  readonly live?: LiveMcpServer;
  readonly gate?: SecurityGate;
  readonly clock?: () => Date;
  /** Omitted in a deployment; a test uses it to build a passport with no checkpoint in hand. */
  readonly readCheckpoint?: (live: LiveMcpServer) => Promise<SignedCheckpoint | undefined>;
  /** Likewise for the signed approval of the running policy. */
  readonly readPolicyVersion?: (live: LiveMcpServer) => Promise<SignedPolicyVersion | undefined>;
};

/**
 * The attestations this document can honestly carry.
 *
 * Three rules, and each one is the same rule: an attestation follows its document.
 *
 *   - The process's standing mechanisms come from the composition (`attestationsOf`).
 *   - `auditIntegrity` is dropped unless a signed checkpoint is in hand. Step 5.0 reported it
 *     because the writer was running and said in the same breath that the first tick might not
 *     have happened; a v2 passport can tell the difference, so it does.
 *   - `controlPlaneIntegrity` is added only when the register holds an approved, signed version of
 *     the policy this server is enforcing, and its signature verified. Until governance has done
 *     that, the passport says nothing about domain 20 rather than claiming it.
 */
export function passportAttestations(
  live: LiveMcpServer,
  checkpoint: SignedCheckpoint | undefined,
  policyVersion: SignedPolicyVersion | undefined,
): Attestations {
  const standing = attestationsOf(live);
  const kept =
    checkpoint === undefined
      ? Object.fromEntries(Object.entries(standing).filter(([key]) => key !== "auditIntegrity"))
      : { ...standing };
  return Object.freeze({
    ...kept,
    // Domain 20: a second operator approved this exact policy and the approval carries an Ed25519
    // signature over the instant the register recorded. The whole contour is behind it — the
    // login, the second factor, the role check on the action and the four-eyes CHECK the database
    // enforces — but the document is what makes it an attestation rather than a claim.
    ...(policyVersion === undefined
      ? {}
      : { controlPlaneIntegrity: Object.freeze({ bound: true, verified: true } as const) }),
  } as Attestations);
}

async function readCheckpointOf(live: LiveMcpServer): Promise<SignedCheckpoint | undefined> {
  return await readLatestSignedCheckpoint(live.evidence.db, {
    verifier: live.evidence.verifier,
  });
}

/**
 * The signed approval of the policy this server is enforcing, when there is one.
 *
 * Matched by IR address, which is what makes this honest: the register may hold many versions, and
 * the only one that says anything about the running server is the one whose policy it is serving.
 * The register's column holds 32 bare hex digits and the composition names its IR `ir-<32 hex>`,
 * so one spelling is chosen (`bareIrHash`) before they are compared.
 *
 * The reader checks the signature itself, so what comes back here is already a document and not a
 * row. `sealPassportV2` would refuse an attestation with no verifying document behind it anyway,
 * which means a bad row would stop the build rather than quietly weaken the passport.
 */
async function readPolicyVersionOf(live: LiveMcpServer): Promise<SignedPolicyVersion | undefined> {
  const irHash = bareIrHash(live.irId);
  return irHash === undefined
    ? undefined
    : readSignedPolicyVersion(live.evidence.db, { irHash, verifier: live.evidence.verifier });
}

function layersOf(
  ir: SecurityPolicyIR,
): { readonly ok: true; readonly layers: Record<string, unknown> } | { readonly ok: false } {
  const cedar = cedarLowering.lower(ir);
  const database = databaseLowering.lower(ir);
  const network = networkLowering.lower(ir);
  const dataFlow = dataFlowLowering.lower(ir);
  if (!cedar.ok || !database.ok || !network.ok || !dataFlow.ok) {
    return { ok: false };
  }
  return {
    ok: true,
    layers: {
      cedar: cedar.output,
      database: database.output,
      network: network.output,
      dataFlow: dataFlow.output,
    },
  };
}

/**
 * What this process has made of the passport, and the one build in flight.
 *
 * A passport is a snapshot of an instant, so keeping one is not staleness, it is the document: the
 * screen shows when it was built and the reader decides whether that is recent enough. Keeping it
 * is also what makes a screen possible at all, since a build runs the whole attack corpus and a
 * page that built on view would run twenty attacks on every refresh.
 *
 * Only a success is kept as the document. A refusal is remembered as the *last attempt* and never
 * as the state of the deployment, for two reasons. A refusal can be transient — the gate found a
 * way through, a checkpoint read timed out — and caching it would turn one bad minute into a
 * process that refuses for its whole life. And a forced rebuild that fails must not destroy the
 * document a regulator is reading: the good passport stays, with the failed attempt noted beside
 * it.
 *
 * The promise is kept, not only the result, so a second caller joins the build in flight rather
 * than being refused.
 */
type PassportStore = {
  inFlight: Promise<LivePassportResult> | undefined;
  built: BuiltPassport | undefined;
  lastFailure: { readonly code: PassportUnavailable; readonly at: number } | undefined;
};

// Process-wide, not module-wide: the "Build the report" action and the screen that shows the
// document are compiled into different webpack layers, each with its own copy of this module
// (see `process-state.ts`).
const getStore = () =>
  workspaceState<PassportStore>("live-passport", () => ({
    inFlight: undefined,
    built: undefined,
    lastFailure: undefined,
  }));

export type BuiltPassport = {
  readonly passport: PassportV2;
  /** The exported file, made once beside the passport so the screen and the route serve one byte stream. */
  readonly body: string;
  /** `Date.now()` when the build settled. The passport's own `producedAt` is the signed instant. */
  readonly settledAt: number;
};

export type PassportState =
  | { readonly kind: "none" }
  | { readonly kind: "building" }
  | {
      readonly kind: "built";
      readonly passport: PassportV2;
      readonly body: string;
      readonly settledAt: number;
      /** A later attempt that refused. The document below is still the one that was signed. */
      readonly staleAttempt?: { readonly code: PassportUnavailable; readonly at: number };
    }
  | { readonly kind: "failed"; readonly code: PassportUnavailable; readonly settledAt: number };

/**
 * What this process has to show, free of charge: a module-variable read, like
 * `getLiveServerOutcome()`. A screen calls this and never the build.
 */
export function getLivePassportSnapshot(): PassportState {
  const { inFlight, built, lastFailure } = getStore();
  if (built !== undefined) {
    return {
      kind: "built",
      ...built,
      ...(lastFailure === undefined ? {} : { staleAttempt: lastFailure }),
    };
  }
  if (lastFailure !== undefined) {
    return { kind: "failed", code: lastFailure.code, settledAt: lastFailure.at };
  }
  return inFlight === undefined ? { kind: "none" } : { kind: "building" };
}

/** Forgets what this process built. Only a test needs it; nothing in a deployment calls it. */
export function resetLivePassport(): void {
  const store = getStore();
  store.inFlight = undefined;
  store.built = undefined;
  store.lastFailure = undefined;
}

/**
 * Builds and seals the live passport, or hands back the one this process already built.
 *
 * Never rejects: every refusal is a fixed code, and no value of a variable, no policy literal and
 * no key reaches it. `force` asks for a fresh document; without it a caller gets the one that
 * exists, because the alternative is a second twenty-attack run for a file already in hand. A
 * caller with no document in hand always builds, so a refusal is retried rather than remembered as
 * the answer.
 */
export async function buildLivePassport(
  deps: LivePassportDeps = {},
  options: { readonly force?: boolean } = {},
): Promise<LivePassportResult> {
  const store = getStore();
  if (options.force !== true && store.built !== undefined) {
    return { ok: true, passport: store.built.passport };
  }
  if (store.inFlight !== undefined) {
    return store.inFlight;
  }
  const started = startBuild(deps);
  store.inFlight = started;
  try {
    return await started;
  } finally {
    store.inFlight = undefined;
  }
}

async function startBuild(deps: LivePassportDeps): Promise<LivePassportResult> {
  const store = getStore();
  try {
    const result = await build(deps);
    if (!result.ok) {
      store.lastFailure = { code: result.code, at: Date.now() };
      return result;
    }
    // Exported here, beside the passport, so the file the route serves is the document the screen
    // verified rather than a second build with its own `producedAt` and its own signature. Inside
    // the `try`, because a throw from the export has to become a code like any other.
    store.built = Object.freeze({
      passport: result.passport,
      body: exportPassport(result.passport),
      settledAt: Date.now(),
    });
    // A fresh document supersedes an earlier refusal; there is nothing stale to report any more.
    store.lastFailure = undefined;
    return result;
  } catch {
    store.lastFailure = { code: "build_failed", at: Date.now() };
    return { ok: false, code: "build_failed" };
  }
}

async function build(deps: LivePassportDeps): Promise<LivePassportResult> {
  let live = deps.live;
  if (live === undefined) {
    const result = await getLiveMcpServer();
    if (!result.ok) {
      return { ok: false, code: "unavailable" };
    }
    live = result.live;
  }
  const { requirement, ir, bundle, manifest, signer, verifier } = live.evidence;

  const lowered = layersOf(ir);
  if (!lowered.ok) {
    return { ok: false, code: "lowering_failed" };
  }
  const consistency = crossLayerCheck(ir, lowered.layers);

  // The real corpus against the real composition, as the producer of any passport must run it.
  const gate = deps.gate ?? createSecurityGate();
  const report = await gate.run(sampleTarget(bundle, VOCABULARY));
  if (!report.passed) {
    return { ok: false, code: "gate_failed" };
  }
  const attacks = projectAttacks(report, { irId: contentId("ir", ir), cedar: bundle });
  if (!attacks.ok) {
    return { ok: false, code: "attacks_invalid" };
  }

  const checkpoint = await (deps.readCheckpoint ?? readCheckpointOf)(live);
  const policyVersion = await (deps.readPolicyVersion ?? readPolicyVersionOf)(live);
  const attestations = passportAttestations(live, checkpoint, policyVersion);
  const coverage = domainCoverage(ir, undefined, { attestations });
  if (!coverage.ok) {
    return { ok: false, code: "coverage_failed" };
  }

  const sealed = sealPassportV2(
    {
      version: "passport-v2",
      requirement,
      ir,
      layers: lowered.layers,
      consistency,
      attacks: attacks.attacks,
      coverage: coverage.report,
      attestations,
      toolManifest: manifest,
      ...(checkpoint === undefined ? {} : { checkpoint }),
      ...(policyVersion === undefined ? {} : { policyVersion }),
    },
    { signer, verifier, clock: { now: deps.clock ?? (() => new Date()) } },
  );
  if (!sealed.ok) {
    return { ok: false, code: "seal_refused" };
  }
  return { ok: true, passport: sealed.passport };
}

/**
 * The file a regulator downloads: the document this process built, or a code saying there is none.
 *
 * It does not build one. Producing a passport runs the real attack corpus and costs seconds of the
 * deployment's CPU, and the route that serves this has no authentication of its own — so a download
 * must not be a way to spend that. An operator asks for the document on the screen, and this hands
 * over exactly those bytes: the same `producedAt`, the same signature.
 */
export function exportLivePassport():
  | { readonly ok: true; readonly body: string }
  | { readonly ok: false; readonly code: PassportUnavailable } {
  const store = getStore();
  return store.built === undefined
    ? { ok: false, code: "unavailable" }
    : { ok: true, body: store.built.body };
}
