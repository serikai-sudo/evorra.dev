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
} from "@mcpshield/security-ir";

import { sampleTarget } from "./compile";
import { VOCABULARY } from "./fixtures";
import { attestationsOf } from "./live-coverage";
import { getLiveMcpServer, type LiveMcpServer } from "./mcp-server";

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
 *   - **`controlPlaneIntegrity` is never recorded**, because no signed policy version exists: the
 *     operator contour was built as primitives in step 20a and the control plane does not use it.
 *     So the `policyVersion` section is absent and domain 20 reads `not_enforced`.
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
};

/**
 * The attestations this document can honestly carry: the process's mechanisms, minus the audit
 * trail when no signed checkpoint was found, and never the control plane.
 */
export function passportAttestations(
  live: LiveMcpServer,
  checkpoint: SignedCheckpoint | undefined,
): Attestations {
  const standing = attestationsOf(live);
  if (checkpoint !== undefined) {
    return standing;
  }
  return Object.freeze(
    Object.fromEntries(
      Object.entries(standing).filter(([key]) => key !== "auditIntegrity"),
    ) as Attestations,
  );
}

async function readCheckpointOf(live: LiveMcpServer): Promise<SignedCheckpoint | undefined> {
  return await readLatestSignedCheckpoint(live.evidence.db, {
    verifier: live.evidence.verifier,
  });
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
let inFlight: Promise<LivePassportResult> | undefined;
let built: BuiltPassport | undefined;
let lastFailure: { readonly code: PassportUnavailable; readonly at: number } | undefined;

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
  inFlight = undefined;
  built = undefined;
  lastFailure = undefined;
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
  if (options.force !== true && built !== undefined) {
    return { ok: true, passport: built.passport };
  }
  if (inFlight !== undefined) {
    return inFlight;
  }
  const started = startBuild(deps);
  inFlight = started;
  try {
    return await started;
  } finally {
    inFlight = undefined;
  }
}

async function startBuild(deps: LivePassportDeps): Promise<LivePassportResult> {
  try {
    const result = await build(deps);
    if (!result.ok) {
      lastFailure = { code: result.code, at: Date.now() };
      return result;
    }
    // Exported here, beside the passport, so the file the route serves is the document the screen
    // verified rather than a second build with its own `producedAt` and its own signature. Inside
    // the `try`, because a throw from the export has to become a code like any other.
    built = Object.freeze({
      passport: result.passport,
      body: exportPassport(result.passport),
      settledAt: Date.now(),
    });
    // A fresh document supersedes an earlier refusal; there is nothing stale to report any more.
    lastFailure = undefined;
    return result;
  } catch {
    lastFailure = { code: "build_failed", at: Date.now() };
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
  const attestations = passportAttestations(live, checkpoint);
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
  return built === undefined ? { ok: false, code: "unavailable" } : { ok: true, body: built.body };
}
