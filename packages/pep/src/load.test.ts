import { createPolicyEngine } from "@mcpshield/policy-engine";
import { describe, expect, it } from "vitest";

import { PEP_MESSAGES } from "./protocol";
import { requestMatrix } from "./test-support/fixtures";
import { CHAOS_AUTHZ_BUNDLE, chaosPdp, chaosRequest, realPdp } from "./test-support/harness";

describe("load: many sequential decisions on one worker", () => {
  it("serves 200 sequential decisions from one worker session, each equal to the engine's", async () => {
    const engine = await createPolicyEngine();
    const pdp = await realPdp();
    try {
      const cases = requestMatrix().slice(0, 200);
      expect(cases).toHaveLength(200);
      const started = performance.now();
      for (const entry of cases) {
        expect(pdp.authorize(entry.request, entry.bundle)).toEqual(
          engine.authorize(entry.request, entry.bundle),
        );
      }
      const perCall = (performance.now() - started) / cases.length;
      // Both sides evaluate in this budget; the round trip must not dominate the decision.
      expect(perCall).toBeLessThan(250);
      expect(pdp.status()).toEqual({
        state: "ready",
        respawns: 0,
        consecutiveFailures: 0,
        halfOpenAttempts: 0,
      });
    } finally {
      await pdp.close();
    }
  });

  it("a crash inside a synchronous burst costs that call and the rest of the burst, then service resumes", async () => {
    const pdp = await chaosPdp({ authorizeTimeoutMs: 2_000 });
    try {
      const outcomes: string[] = [];
      for (let index = 0; index < 200; index += 1) {
        const command = index === 99 ? "crash" : "allow";
        const decision = pdp.authorize(chaosRequest(command), CHAOS_AUTHZ_BUNDLE);
        outcomes.push(
          decision.decision === "allow" ? "allow" : (decision.errors[0]?.message ?? "deny"),
        );
      }
      expect(outcomes.slice(0, 99)).toEqual(Array.from({ length: 99 }, () => "allow"));
      expect(outcomes[99]).toBe(PEP_MESSAGES.workerExit);
      // No event-loop turn happened inside the burst, so the replacement could not be ready yet.
      expect(outcomes.slice(100)).toEqual(
        Array.from({ length: 100 }, () => PEP_MESSAGES.restarting),
      );
      expect(outcomes.filter((outcome) => outcome === "allow")).toHaveLength(99);
      await pdp.whenReady();
      expect(pdp.authorize(chaosRequest("allow"), CHAOS_AUTHZ_BUNDLE).decision).toBe("allow");
      expect(pdp.status()).toEqual({
        state: "ready",
        respawns: 1,
        consecutiveFailures: 0,
        halfOpenAttempts: 0,
        lastFailure: "worker_exit",
      });
    } finally {
      await pdp.close();
    }
  });
});
