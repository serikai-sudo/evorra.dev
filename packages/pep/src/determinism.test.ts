import { createPolicyEngine } from "@mcpshield/policy-engine";
import { describe, expect, it } from "vitest";

import { allowedCall, requestMatrix } from "./test-support/fixtures";
import { realPdp } from "./test-support/harness";

describe("determinism: the worker boundary adds nothing to the decision", () => {
  it("answers one request identically ten times, from two independent workers", async () => {
    const [first, second] = await Promise.all([realPdp(), realPdp()]);
    try {
      const { request, bundle } = allowedCall();
      const answers = new Set<string>();
      for (let round = 0; round < 10; round += 1) {
        answers.add(JSON.stringify(first.authorize(request, bundle)));
        answers.add(JSON.stringify(second.authorize(request, bundle)));
      }
      expect(answers.size).toBe(1);
      expect([...answers][0]).toBe(
        JSON.stringify({ decision: "allow", reasons: ["permit-0001"], errors: [] }),
      );
    } finally {
      await Promise.all([first.close(), second.close()]);
    }
  });

  it("decides the matrix the same in reverse order and across a fresh worker", async () => {
    const engine = await createPolicyEngine();
    const [first, second] = await Promise.all([realPdp(), realPdp()]);
    try {
      const matrix = requestMatrix();
      const forward = matrix.map((entry) =>
        JSON.stringify(first.authorize(entry.request, entry.bundle)),
      );
      const backward = [...matrix]
        .reverse()
        .map((entry) => JSON.stringify(second.authorize(entry.request, entry.bundle)))
        .reverse();
      const reference = matrix.map((entry) =>
        JSON.stringify(engine.authorize(entry.request, entry.bundle)),
      );
      expect(backward).toEqual(forward);
      expect(forward).toEqual(reference);
    } finally {
      await Promise.all([first.close(), second.close()]);
    }
  });
});
