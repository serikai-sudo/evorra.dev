import { aroundAll } from "vitest";
import { inWorkspace } from "@/lib/workspace-context";
import { domainCoverage, liftToIR } from "@mcpshield/security-ir";
import { describe, expect, it } from "vitest";

import { compilerContext, SAMPLE_PROPOSAL } from "./compile";
import { VOCABULARY } from "./fixtures";
import { attestationsOf } from "./live-coverage";
import type { LiveMcpServer } from "./mcp-server";

/**
 * What this deployment may claim. The rule these tests exist for: no attestation without a
 * mechanism, and a mechanism is only what the composition recorded as standing — never what a
 * getter or a prototype says.
 */

/** Only the field `attestationsOf` reads; the rest of the composition is not its business. */
function liveWith(mechanisms: unknown): LiveMcpServer {
  return { mechanisms } as unknown as LiveMcpServer;
}

describe("live attestations", () => {
  it("claims nothing when there is no live server", () => {
    expect(attestationsOf(undefined)).toEqual({});
    expect(Object.isFrozen(attestationsOf(undefined))).toBe(true);
  });

  it("claims one mechanism per flag the composition recorded", () => {
    expect(
      attestationsOf(liveWith({ identity: true, manifest: false, audit: true, resilience: false })),
    ).toEqual({
      identityIntegrity: { bound: true, verified: true },
      auditIntegrity: { bound: true, verified: true },
    });
    expect(
      attestationsOf(liveWith({ identity: true, manifest: true, audit: true, resilience: true })),
    ).toEqual({
      identityIntegrity: { bound: true, verified: true },
      toolManifest: { bound: true, verified: true },
      auditIntegrity: { bound: true, verified: true },
      resourceResilience: { bound: true, verified: true },
    });
  });

  it("never claims the control-plane integrity of step 20b", () => {
    const every = attestationsOf(
      liveWith({ identity: true, manifest: true, audit: true, resilience: true }),
    );
    expect(Object.hasOwn(every, "controlPlaneIntegrity")).toBe(false);
  });

  it("reads only own data properties that are the literal true", () => {
    const inherited: unknown = Object.create({ identity: true });
    const getter = {
      get identity(): boolean {
        return true;
      },
    };
    for (const mechanisms of [
      undefined,
      null,
      42,
      {},
      { identity: 1 },
      { identity: "true" },
      inherited,
      getter,
    ]) {
      expect(attestationsOf(liveWith(mechanisms)), JSON.stringify(mechanisms ?? null)).toEqual({});
    }
  });

  it("lifts domain 05 to enforced in a real coverage report, and never to proven", () => {
    const lifted = liftToIR(SAMPLE_PROPOSAL, compilerContext(VOCABULARY));
    if (!lifted.ok) {
      throw new Error(lifted.code);
    }
    const attestations = attestationsOf(
      liveWith({ identity: true, manifest: true, audit: true, resilience: true }),
    );
    const report = domainCoverage(lifted.ir, undefined, { attestations });
    if (!report.ok) {
      throw new Error(`${report.code} ${report.path}`);
    }
    const entry = (id: string): { status: string; backedBy: readonly string[] } => {
      const found = report.report.domains.find((domain) => domain.domainId === id);
      if (found === undefined) {
        throw new Error(id);
      }
      return { status: found.status, backedBy: found.backedBy };
    };
    expect(entry("05")).toEqual({ status: "enforced", backedBy: ["signed_identity"] });
    expect(entry("06").backedBy).toEqual(["signed_manifest"]);
    expect(entry("15").backedBy).toEqual(["signed_resilience"]);
    expect(entry("22").backedBy).toEqual(["signed_checkpoints"]);
    // Still not enforced, and honestly so: nothing of the operator contour is wired yet.
    expect(entry("20")).toEqual({ status: "not_enforced", backedBy: ["none"] });
    // The four layers are the only domains a report may ever call proven.
    for (const domain of report.report.domains) {
      if (domain.status === "proven") {
        expect(["01", "02", "03", "04"]).toContain(domain.domainId);
      }
    }
  });
});

aroundAll((run) => inWorkspace("test-workspace", run));
