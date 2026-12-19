import type { AdmissionOrchestrator } from "@mcpshield/admission";
import type { Database } from "@mcpshield/db";
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";

import type { AutoProvisionResult } from "./admission-provisioning";
import { type PipelineDeps, runAdmissionPipeline } from "./admission-pipeline";

/**
 * One pass of the admissions pipeline, shared by the reviewer's button and the public `/apply`
 * action. Pinned here on fakes: only a policy approval reaches the provisioning door; a deferral,
 * a decline and a refusal never do; a decided application whose workspace never came is finished;
 * a provisioning that does not land is said; and an engine that does not load is `unavailable`,
 * never a throw. The live path is the hosted-db suite.
 */

const APP = "app_7Fk3Rb9xQ2m0Td5Lp8Wq1A";
const DB = {} as unknown as Database;

type Answer = Awaited<ReturnType<AdmissionOrchestrator["orchestrate"]>>;

/** The pipeline reads only the discriminant and its one field; the rest of a result is noise. */
function ans(fields: { kind: string; outcome?: string; reason?: string; code?: string }): Answer {
  return fields as unknown as Answer;
}

function harness(
  answer: Answer | "throws",
  provisioned: AutoProvisionResult = { ok: true, workspaceId: "kaspi", already: false },
): { deps: PipelineDeps; calls: { orchestrate: string[]; provision: string[] } } {
  const calls = { orchestrate: [] as string[], provision: [] as string[] };
  const orchestrator = {
    orchestrate: (db: Database, input: { applicationId: string }) => {
      expect(db).toBe(DB);
      calls.orchestrate.push(input.applicationId);
      return Promise.resolve(answer);
    },
  } as unknown as AdmissionOrchestrator;
  return {
    calls,
    deps: {
      db: DB,
      platformId: "evorra",
      clock: () => 1_700_000_000_000,
      loadOrchestrator: (platformId) => {
        expect(platformId).toBe("evorra");
        return answer === "throws"
          ? Promise.reject(new Error("cedar did not load"))
          : Promise.resolve(orchestrator);
      },
      provision: (deps, input) => {
        expect(deps.db).toBe(DB);
        calls.provision.push(input.applicationId);
        return Promise.resolve(provisioned);
      },
    },
  };
}

describe("the admissions pipeline", () => {
  it("provisions the workspace when the policy approves", async () => {
    const { deps, calls } = harness(ans({ kind: "decided", outcome: "auto_approve" }));
    const state = await runAdmissionPipeline(deps, APP);
    expect(state).toEqual({ status: "provisioned", workspaceId: "kaspi" });
    expect(Object.isFrozen(state)).toBe(true);
    expect(calls).toEqual({ orchestrate: [APP], provision: [APP] });
  });

  it("says the workspace is missing when the approval cannot be provisioned", async () => {
    for (const code of ["slug_taken", "unavailable"] as const) {
      const { deps } = harness(ans({ kind: "decided", outcome: "auto_approve" }), {
        ok: false,
        code,
      });
      expect(await runAdmissionPipeline(deps, APP)).toEqual({ status: "unprovisioned", code });
    }
  });

  it("never provisions a decline, a deferral or a refusal", async () => {
    const answers: readonly [Answer, unknown][] = [
      [
        ans({ kind: "decided", outcome: "auto_decline" }),
        { status: "decided", outcome: "auto_decline" },
      ],
      [
        ans({ kind: "deferred", reason: "incomplete_signals" }),
        { status: "deferred", reason: "incomplete_signals" },
      ],
      [
        ans({ kind: "deferred", reason: "non_kz_identifier" }),
        { status: "deferred", reason: "non_kz_identifier" },
      ],
      [
        ans({ kind: "refused", code: "application_not_found" }),
        { status: "refused", code: "application_not_found" },
      ],
      [
        ans({ kind: "refused", code: "invalid_input" }),
        { status: "refused", code: "invalid_input" },
      ],
    ];
    for (const [answer, expected] of answers) {
      const { deps, calls } = harness(answer);
      expect(await runAdmissionPipeline(deps, APP)).toEqual(expected);
      expect(calls.provision).toEqual([]);
    }
  });

  it("finishes a decided application whose workspace never came", async () => {
    const refused = ans({ kind: "refused", code: "application_not_collecting" });
    const fresh = harness(refused);
    expect(await runAdmissionPipeline(fresh.deps, APP)).toEqual({
      status: "provisioned",
      workspaceId: "kaspi",
    });
    expect(fresh.calls.provision).toEqual([APP]);

    const already = harness(refused, { ok: true, workspaceId: "kaspi", already: true });
    expect(await runAdmissionPipeline(already.deps, APP)).toEqual({
      status: "refused",
      code: "application_not_collecting",
    });

    const taken = harness(refused, { ok: false, code: "slug_taken" });
    expect(await runAdmissionPipeline(taken.deps, APP)).toEqual({
      status: "unprovisioned",
      code: "slug_taken",
    });

    // A human decision or a decline is not the pipeline's to provision: the refusal stands.
    for (const code of ["not_auto_approval", "not_decided", "not_found"] as const) {
      const other = harness(refused, { ok: false, code });
      expect(await runAdmissionPipeline(other.deps, APP)).toEqual({
        status: "refused",
        code: "application_not_collecting",
      });
    }
  });

  it("answers unavailable, never a throw, when the policy engine does not load", async () => {
    const { deps, calls } = harness("throws");
    expect(await runAdmissionPipeline(deps, APP)).toEqual({
      status: "refused",
      code: "unavailable",
    });
    expect(calls).toEqual({ orchestrate: [], provision: [] });
  });

  it("provisions only through the pipeline's door, never the human one", () => {
    const source = readFileSync(new URL("./admission-pipeline.ts", import.meta.url), "utf8");
    expect(source).toMatch(/deps\.provision \?\? autoProvisionWorkspace/u);
    expect(source).not.toMatch(/\bprovisionWorkspace\(/u);
  });
});
