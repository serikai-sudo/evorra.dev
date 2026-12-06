import { aroundAll } from "vitest";
import { inWorkspace } from "@/lib/workspace-context";
import { generateKeyPairSync } from "node:crypto";

import type { SignedCheckpoint } from "@mcpshield/audit";
import type { SecurityGate } from "@mcpshield/security-gate";
import {
  createEd25519SignerFromKeys,
  createEd25519VerifierFromKeys,
  parsePassport,
  sealCheckpoint,
  sealPolicyVersion,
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
  type SignedPolicyVersion,
} from "@mcpshield/security-ir";
import { beforeAll, beforeEach, describe, expect, it } from "vitest";

import { compilerContext, SAMPLE_PROPOSAL } from "./compile";
import { SAMPLE_REQUIREMENT, VOCABULARY } from "./fixtures";
import {
  buildLivePassport,
  exportLivePassport,
  getLivePassportSnapshot,
  passportAttestations,
  resetLivePassport,
} from "./live-passport";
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
let signedPolicyVersion: SignedPolicyVersion;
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
  // The approval a second operator would have signed on the governance screen, over this very
  // policy: a version of another policy is what the IR match in the builder exists to refuse.
  const sealedVersion = sealPolicyVersion(
    {
      versionNumber: 7,
      requirementText: SAMPLE_REQUIREMENT,
      irHash: contentId("ir", ir).slice("ir-".length),
      bundleDigest: canonicalDigest(bundle),
      authorSub: "a.author@bank.example",
      approverSub: "b.approver@bank.example",
      approvedAt: "2026-11-28T08:30:00.000Z",
    },
    { signer },
  );
  if (!manifest.ok || !sealedCheckpoint.ok || !sealedVersion.ok) {
    throw new Error("sealing");
  }
  checkpoint = sealedCheckpoint.signed;
  signedPolicyVersion = sealedVersion.signed;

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
  // The process keeps what it built, so each case starts from a process that has built nothing.
  beforeEach(() => {
    resetLivePassport();
  });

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
    // Nobody has approved the running policy here, so domain 20 says so.
    expect(statusOf(built, "20")).toBe("not_enforced");
  });

  it("carries the signed approval of the running policy and attests the control plane", async () => {
    const built = await buildLivePassport({
      live,
      clock: CLOCK.now,
      readCheckpoint: () => Promise.resolve(checkpoint),
      readPolicyVersion: () => Promise.resolve(signedPolicyVersion),
    });
    if (!built.ok) {
      throw new Error(built.code);
    }
    expect(built.passport.policyVersion).toEqual(signedPolicyVersion);
    expect(built.passport.attestations.controlPlaneIntegrity).toEqual({
      bound: true,
      verified: true,
    });
    expect(statusOf(built, "20")).toBe("enforced");
    // `enforced` and never `proven`: domain 20 is not formally verifiable, and the seal plus the
    // verifier both hold that cap.
    expect(verifyPassport(built.passport, { verifier })).toEqual({ valid: true, failures: [] });
    expect(built.passport.coverage.domains.filter((d) => d.status === "proven")).toHaveLength(4);
    expect(built.passport.coverage.domains.find((d) => d.domainId === "20")?.backedBy).toEqual([
      "signed_governance",
    ]);
  });

  it("refuses to attest the control plane on a version of another policy", async () => {
    // The reader matches by IR address precisely so this cannot happen in a deployment; the seal
    // is the backstop, and it refuses rather than signing a document that does not fit.
    const other = sealPolicyVersion(
      {
        versionNumber: 8,
        requirementText: "Something else entirely, approved by two other people.",
        irHash: "ab".repeat(16),
        bundleDigest: "cd".repeat(32),
        authorSub: "a.author@bank.example",
        approverSub: "b.approver@bank.example",
        approvedAt: "2026-11-28T08:45:00.000Z",
      },
      { signer },
    );
    if (!other.ok) {
      throw new Error(other.code);
    }
    const built = await buildLivePassport({
      live,
      clock: CLOCK.now,
      readCheckpoint: () => Promise.resolve(checkpoint),
      readPolicyVersion: () => Promise.resolve(other.signed),
    });
    expect(built).toEqual({ ok: false, code: "seal_refused" });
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
    const built = await buildLivePassport({
      live,
      clock: CLOCK.now,
      readCheckpoint: () => Promise.resolve(checkpoint),
    });
    if (!built.ok) {
      throw new Error(built.code);
    }
    const exported = exportLivePassport();
    if (!exported.ok) {
      throw new Error(exported.code);
    }
    const parsed = parsePassport(exported.body);
    if (!parsed.ok) {
      throw new Error(parsed.code);
    }
    expect(verifyPassport(parsed.value, { verifier })).toEqual({ valid: true, failures: [] });
  });

  it("builds once, and a second caller joins that build instead of being refused", async () => {
    // Two operators opening the screen while a build runs must not have one of them told the
    // report is unavailable. They are asking for the same document, so they get the same one.
    let runs = 0;
    const deps = {
      live,
      clock: CLOCK.now,
      readCheckpoint: (): Promise<SignedCheckpoint> => {
        runs += 1;
        return Promise.resolve(checkpoint);
      },
    };
    const first = buildLivePassport(deps);
    expect(getLivePassportSnapshot().kind).toBe("building");
    const second = buildLivePassport(deps);
    const [a, b] = await Promise.all([first, second]);
    if (!a.ok || !b.ok) {
      throw new Error("build");
    }
    expect(a.passport).toBe(b.passport);
    expect(runs).toBe(1);
  });

  it("hands back what it built rather than running the corpus again", async () => {
    let runs = 0;
    const deps = {
      live,
      clock: CLOCK.now,
      readCheckpoint: (): Promise<SignedCheckpoint> => {
        runs += 1;
        return Promise.resolve(checkpoint);
      },
    };
    const first = await buildLivePassport(deps);
    const again = await buildLivePassport(deps);
    if (!first.ok || !again.ok) {
      throw new Error("build");
    }
    // The same document, not merely an equal one: the signature and the instant are the document.
    expect(again.passport).toBe(first.passport);
    expect(runs).toBe(1);

    // And a caller who wants a fresh document says so, which is the only way to get one.
    const forced = await buildLivePassport(deps, { force: true });
    if (!forced.ok) {
      throw new Error(forced.code);
    }
    expect(forced.passport).not.toBe(first.passport);
    expect(runs).toBe(2);
  });

  it("serves the file of the passport on the screen, not a second build of it", async () => {
    const deps = {
      live,
      clock: CLOCK.now,
      readCheckpoint: (): Promise<SignedCheckpoint> => Promise.resolve(checkpoint),
    };
    const built = await buildLivePassport(deps);
    const exported = exportLivePassport();
    if (!built.ok || !exported.ok) {
      throw new Error("build");
    }
    const snapshot = getLivePassportSnapshot();
    expect(snapshot.kind).toBe("built");
    if (snapshot.kind !== "built") {
      return;
    }
    // One document: the bytes the route serves parse back to the passport the screen verified.
    expect(snapshot.body).toBe(exported.body);
    expect(snapshot.passport).toBe(built.passport);
    const parsed = parsePassport(exported.body);
    if (!parsed.ok) {
      throw new Error(parsed.code);
    }
    expect(JSON.stringify(parsed.value)).toContain(built.passport.digests.coverage);
  });

  it("reports a refusal as the last attempt, and retries rather than keeping it forever", async () => {
    // A refusal can be transient: the gate found a way through, a checkpoint read timed out.
    // Caching one the way a document is cached would turn a bad minute into a process that
    // refuses for its whole life, and before this screen existed every request retried.
    let attempts = 0;
    const deps = {
      live,
      clock: CLOCK.now,
      readCheckpoint: (): Promise<SignedCheckpoint> => {
        attempts += 1;
        throw new Error("boom");
      },
    };
    expect(await buildLivePassport(deps)).toEqual({ ok: false, code: "build_failed" });
    expect(getLivePassportSnapshot()).toMatchObject({ kind: "failed", code: "build_failed" });
    expect(await buildLivePassport(deps)).toEqual({ ok: false, code: "build_failed" });
    expect(attempts).toBe(2);
  });

  it("keeps the document a regulator is reading when a rebuild refuses", async () => {
    // The worst version of caching a failure: an operator presses build, the gate finds a way
    // through, and the valid passport someone was reading disappears along with the download.
    const good = await buildLivePassport({
      live,
      clock: CLOCK.now,
      readCheckpoint: () => Promise.resolve(checkpoint),
    });
    if (!good.ok) {
      throw new Error(good.code);
    }
    const failed = await buildLivePassport(
      {
        live,
        clock: CLOCK.now,
        readCheckpoint: () => {
          throw new Error("boom");
        },
      },
      { force: true },
    );
    expect(failed).toEqual({ ok: false, code: "build_failed" });

    // The other half of the same rule: a build that answers with a code rather than throwing. The
    // gate finding a way through is the realistic case, and it must not take the document either.
    const refused = await buildLivePassport(
      {
        live,
        clock: CLOCK.now,
        readCheckpoint: () => Promise.resolve(checkpoint),
        // Only `passed` is read before the build refuses, so the rest of a report is not built.
        gate: { run: () => Promise.resolve({ passed: false }) } as unknown as SecurityGate,
      },
      { force: true },
    );
    expect(refused).toEqual({ ok: false, code: "gate_failed" });

    const snapshot = getLivePassportSnapshot();
    expect(snapshot.kind).toBe("built");
    if (snapshot.kind !== "built") {
      return;
    }
    expect(snapshot.passport).toBe(good.passport);
    // And the failed attempt is reported beside it rather than swallowed.
    expect(snapshot.staleAttempt).toMatchObject({ code: "gate_failed" });
    expect(exportLivePassport()).toEqual({ ok: true, body: snapshot.body });
  }, 180_000);

  it("serves nothing until an operator has produced something", () => {
    // The download route calls this and must not be a way to spend seconds of CPU on the corpus:
    // it has no authentication of its own.
    expect(exportLivePassport()).toEqual({ ok: false, code: "unavailable" });
  });

  it("has nothing to show before anything asks for a passport", () => {
    expect(getLivePassportSnapshot()).toEqual({ kind: "none" });
  });

  it("has no passport when there is no live server, and names nothing in saying so", async () => {
    // No worker path in a test environment, so the composition cannot come up.
    const built = await buildLivePassport();
    expect(built).toEqual({ ok: false, code: "unavailable" });
    const exported = exportLivePassport();
    expect(exported).toEqual({ ok: false, code: "unavailable" });
    const serialised = JSON.stringify([built, exported]);
    for (const literal of ["DATABASE_URL", "MCPSHIELD", "postgres", "credit-dossier-read"]) {
      expect(serialised, literal).not.toContain(literal);
    }
  });
});

describe("passportAttestations", () => {
  it("follows the documents in hand, not the mechanisms in the process", () => {
    expect(Object.keys(passportAttestations(live, checkpoint, undefined)).sort()).toEqual([
      "auditIntegrity",
      "identityIntegrity",
      "resourceResilience",
      "toolManifest",
    ]);
    expect(Object.keys(passportAttestations(live, undefined, undefined)).sort()).toEqual([
      "identityIntegrity",
      "resourceResilience",
      "toolManifest",
    ]);
  });

  it("attests the control plane only with a signed policy version in hand", () => {
    // The register's existence, a login and a role check all stand on this deployment. None of
    // them is what turns domain 20 on: the approved, signed version of the running policy is.
    expect(Object.keys(passportAttestations(live, checkpoint, signedPolicyVersion)).sort()).toEqual(
      [
        "auditIntegrity",
        "controlPlaneIntegrity",
        "identityIntegrity",
        "resourceResilience",
        "toolManifest",
      ],
    );
    expect(passportAttestations(live, checkpoint, signedPolicyVersion)).toMatchObject({
      controlPlaneIntegrity: { bound: true, verified: true },
    });
    expect(Object.keys(passportAttestations(live, undefined, signedPolicyVersion)).sort()).toEqual([
      "controlPlaneIntegrity",
      "identityIntegrity",
      "resourceResilience",
      "toolManifest",
    ]);
  });

  it("attests nothing for a composition that stood nothing up", () => {
    const bare = {
      mechanisms: { identity: false, manifest: false, audit: false, resilience: false },
    };
    expect(passportAttestations(bare as unknown as LiveMcpServer, checkpoint, undefined)).toEqual(
      {},
    );
    // The control plane's attestation does not depend on the request path: its document says a
    // second operator approved the policy, which is true whatever the composition stood up.
    expect(
      Object.keys(
        passportAttestations(bare as unknown as LiveMcpServer, checkpoint, signedPolicyVersion),
      ),
    ).toEqual(["controlPlaneIntegrity"]);
  });
});

aroundAll((run) => inWorkspace("test-workspace", run));
