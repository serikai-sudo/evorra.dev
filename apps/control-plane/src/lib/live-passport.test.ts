import { generateKeyPairSync } from "node:crypto";

import type { SignedCheckpoint } from "@mcpshield/audit";
import {
  createEd25519SignerFromKeys,
  createEd25519VerifierFromKeys,
  parsePassport,
  sealCheckpoint,
  sealToolManifest,
  verifyPassport,
  type Signer,
  type Verifier,
} from "@mcpshield/evidence";
import {
  buildToolManifest,
  canonicalDigest,
  cedarLowering,
  contentId,
  liftToIR,
  type SecurityPolicyIR,
} from "@mcpshield/security-ir";
import { beforeAll, describe, expect, it } from "vitest";

import { compilerContext, SAMPLE_PROPOSAL } from "./compile";
import { SAMPLE_REQUIREMENT, VOCABULARY } from "./fixtures";
import { buildLivePassport, exportLivePassport, passportAttestations } from "./live-passport";
import type { LiveMcpServer } from "./mcp-server";

/**
 * The live v2 passport, built without a database or a worker: the gate runs in memory, and the
 * only parts the builder needs from the composition are its IR, its bundle, its signed manifest
 * and its keys, all of which are handed over here. The success path through Postgres and the real
 * worker is in `src/app/api/mcp/mcp-live.integration.test.ts`.
 *
 * What is being held to account: that an attestation in the file is backed by a document in the
 * same file, and that the two mechanisms with no document — identity and resilience — are still
 * recorded, since the passport presents them as the producer's word rather than as checked.
 */

let ir: SecurityPolicyIR;
let signer: Signer;
let verifier: Verifier;
let checkpoint: SignedCheckpoint;
let live: LiveMcpServer;

const CLOCK = { now: () => new Date("2026-11-28T09:00:00.000Z") };

beforeAll(() => {
  const lifted = liftToIR(SAMPLE_PROPOSAL, compilerContext(VOCABULARY));
  if (!lifted.ok) {
    throw new Error(lifted.code);
  }
  ir = lifted.ir;
  const lowered = cedarLowering.lower(ir);
  if (!lowered.ok) {
    throw new Error("lowering failed");
  }
  const bundle = lowered.output;

  const pair = generateKeyPairSync("ed25519");
  const signerResult = createEd25519SignerFromKeys({
    privateKey: pair.privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
  });
  const verifierResult = createEd25519VerifierFromKeys({
    publicKey: pair.publicKey.export({ type: "spki", format: "pem" }).toString(),
  });
  if (!signerResult.ok || !verifierResult.ok) {
    throw new Error("keys");
  }
  signer = signerResult.signer;
  verifier = verifierResult.verifier;

  const built = buildToolManifest(ir, {
    bindings: VOCABULARY.actions.map((action) => ({
      tool: action.id,
      implId: `demo-${action.id}`,
      version: "1.0.0",
    })),
  });
  if (!built.ok) {
    throw new Error(`${built.code} ${built.path}`);
  }
  const manifest = sealToolManifest(built.spec, { signer, clock: CLOCK });
  const sealedCheckpoint = sealCheckpoint(
    { sequenceNumber: 42, hash: "7c".repeat(32) },
    { signer, clock: CLOCK },
  );
  if (!manifest.ok || !sealedCheckpoint.ok) {
    throw new Error("sealing");
  }
  checkpoint = sealedCheckpoint.signed;

  // Only the fields the builder reads; the rest of a live server plays no part in a passport.
  live = {
    mechanisms: { identity: true, manifest: true, audit: true, resilience: true },
    evidence: {
      requirement: SAMPLE_REQUIREMENT,
      ir,
      bundle,
      manifest: manifest.manifest,
      signer,
      verifier,
      db: undefined as never,
    },
    irId: contentId("ir", ir),
  } as unknown as LiveMcpServer;

  expect(built.spec.cedarBundleDigest).toBe(canonicalDigest(bundle));
});

function statusOf(
  passport: Awaited<ReturnType<typeof buildLivePassport>>,
  domainId: string,
): string | undefined {
  if (!passport.ok) {
    throw new Error(passport.code);
  }
  return passport.passport.coverage.domains.find((entry) => entry.domainId === domainId)?.status;
}

describe("the live v2 passport", () => {
  it("builds, verifies, and nests the manifest and the checkpoint", async () => {
    const built = await buildLivePassport({
      live,
      clock: CLOCK.now,
      readCheckpoint: () => Promise.resolve(checkpoint),
    });
    if (!built.ok) {
      throw new Error(built.code);
    }
    expect(verifyPassport(built.passport, { verifier })).toEqual({ valid: true, failures: [] });
    expect(built.passport.toolManifest?.spec.irId).toBe(contentId("ir", ir));
    expect(built.passport.checkpoint).toEqual(checkpoint);
    // The real corpus ran against the real composition.
    expect(built.passport.attacks).toMatchObject({
      corpus: "default",
      passed: true,
      totalAttacks: 20,
      defeated: 20,
      vacuous: [],
    });
    expect(statusOf(built, "06")).toBe("enforced");
    expect(statusOf(built, "22")).toBe("enforced");
  });

  it("records the two attestations that have no document, and never the control plane", async () => {
    const built = await buildLivePassport({
      live,
      clock: CLOCK.now,
      readCheckpoint: () => Promise.resolve(checkpoint),
    });
    if (!built.ok) {
      throw new Error(built.code);
    }
    // Identity and resilience are the producer's word; the passport carries them as that, and a
    // verifier demands no document for them.
    expect(built.passport.attestations.identityIntegrity).toEqual({
      bound: true,
      verified: true,
    });
    expect(built.passport.attestations.resourceResilience).toEqual({
      bound: true,
      verified: true,
    });
    expect(built.passport.attestations.controlPlaneIntegrity).toBeUndefined();
    expect(built.passport.policyVersion).toBeUndefined();
    expect(statusOf(built, "05")).toBe("enforced");
    expect(statusOf(built, "15")).toBe("enforced");
    // Domain 20 has no signed version register in this deployment, and says so.
    expect(statusOf(built, "20")).toBe("not_enforced");
  });

  it("claims nothing about the audit trail when no checkpoint has been written", async () => {
    // Step 5.0 attested `auditIntegrity` because the writer was running. A v2 passport can tell
    // the difference, so with no signed checkpoint in hand the attestation is simply absent —
    // and the seal would have refused it as unbacked had it been recorded anyway.
    const built = await buildLivePassport({
      live,
      clock: CLOCK.now,
      readCheckpoint: () => Promise.resolve(undefined),
    });
    if (!built.ok) {
      throw new Error(built.code);
    }
    expect(built.passport.checkpoint).toBeUndefined();
    expect(built.passport.attestations.auditIntegrity).toBeUndefined();
    expect(statusOf(built, "22")).toBe("not_enforced");
    expect(verifyPassport(built.passport, { verifier })).toEqual({ valid: true, failures: [] });
  });

  it("exports a file a regulator can parse and verify offline", async () => {
    const exported = await exportLivePassport({
      live,
      clock: CLOCK.now,
      readCheckpoint: () => Promise.resolve(checkpoint),
    });
    if (!exported.ok) {
      throw new Error(exported.code);
    }
    const parsed = parsePassport(exported.body);
    if (!parsed.ok) {
      throw new Error(parsed.code);
    }
    expect(verifyPassport(parsed.value, { verifier })).toEqual({ valid: true, failures: [] });
  });

  it("builds one at a time", async () => {
    const first = buildLivePassport({
      live,
      clock: CLOCK.now,
      readCheckpoint: () => Promise.resolve(checkpoint),
    });
    const second = await buildLivePassport({ live, clock: CLOCK.now });
    expect(second).toEqual({ ok: false, code: "busy" });
    expect((await first).ok).toBe(true);
  });

  it("has no passport when there is no live server, and names nothing in saying so", async () => {
    // No worker path in a test environment, so the composition cannot come up.
    const built = await buildLivePassport();
    expect(built).toEqual({ ok: false, code: "unavailable" });
    const exported = await exportLivePassport();
    expect(exported).toEqual({ ok: false, code: "unavailable" });
    const serialised = JSON.stringify([built, exported]);
    for (const literal of ["DATABASE_URL", "MCPSHIELD", "postgres", "credit-dossier-read"]) {
      expect(serialised, literal).not.toContain(literal);
    }
  });
});

describe("passportAttestations", () => {
  it("follows the documents in hand, not the mechanisms in the process", () => {
    expect(Object.keys(passportAttestations(live, checkpoint)).sort()).toEqual([
      "auditIntegrity",
      "identityIntegrity",
      "resourceResilience",
      "toolManifest",
    ]);
    expect(Object.keys(passportAttestations(live, undefined)).sort()).toEqual([
      "identityIntegrity",
      "resourceResilience",
      "toolManifest",
    ]);
  });

  it("attests nothing for a composition that stood nothing up", () => {
    const bare = {
      mechanisms: { identity: false, manifest: false, audit: false, resilience: false },
    };
    expect(passportAttestations(bare as unknown as LiveMcpServer, checkpoint)).toEqual({});
  });
});
