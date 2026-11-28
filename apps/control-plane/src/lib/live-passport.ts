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
  | "busy"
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

let running = false;

/**
 * Builds and seals the live passport. Never rejects: every refusal is a fixed code, and no value
 * of a variable, no policy literal and no key reaches it. One build at a time per process.
 */
export async function buildLivePassport(deps: LivePassportDeps = {}): Promise<LivePassportResult> {
  if (running) {
    return { ok: false, code: "busy" };
  }
  running = true;
  try {
    return await build(deps);
  } catch {
    return { ok: false, code: "build_failed" };
  } finally {
    running = false;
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

/** The passport as the file a regulator downloads, or a code saying why there is none. */
export async function exportLivePassport(
  deps: LivePassportDeps = {},
): Promise<
  | { readonly ok: true; readonly body: string }
  | { readonly ok: false; readonly code: PassportUnavailable }
> {
  const built = await buildLivePassport(deps);
  return built.ok ? { ok: true, body: exportPassport(built.passport) } : built;
}
