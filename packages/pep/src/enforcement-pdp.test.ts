import { fileURLToPath } from "node:url";

import {
  type AuthorizationBundle,
  createPolicyEngine,
  type PolicyEngine,
} from "@mcpshield/policy-engine";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

import { createEnforcementPdp, defaultWorkerPath } from "./enforcement-pdp";
import { PEP_MESSAGES } from "./protocol";
import {
  allowedCall,
  BROKEN_BUNDLE,
  NORTH_STAR_BUNDLE,
  PERMIT_ALL_BUNDLE,
  requestMatrix,
} from "./test-support/fixtures";
import { realPdp } from "./test-support/harness";
import { workerPaths } from "./test-support/workers";
import { type EnforcementPdp, PepError } from "./types";

let engine: PolicyEngine;
let pdp: EnforcementPdp;

beforeAll(async () => {
  [engine, pdp] = await Promise.all([createPolicyEngine(), realPdp()]);
});

afterAll(async () => {
  await pdp.close();
});

describe("createEnforcementPdp: contract parity with policy-engine", () => {
  it("decides every case of the north-star matrix exactly like the in-process engine", () => {
    const matrix = requestMatrix();
    expect(matrix.length).toBeGreaterThanOrEqual(576);
    let allows = 0;
    for (const entry of matrix) {
      const expected = engine.authorize(entry.request, entry.bundle);
      const actual = pdp.authorize(entry.request, entry.bundle);
      expect(actual, entry.id).toEqual(expected);
      if (expected.decision === "allow") {
        allows += 1;
      }
    }
    // The matrix exercises both outcomes: officers in their branch in hours get through.
    expect(allows).toBeGreaterThan(0);
    expect(allows).toBeLessThan(matrix.length);
    expect(pdp.status()).toEqual({
      state: "ready",
      respawns: 0,
      consecutiveFailures: 0,
      halfOpenAttempts: 0,
    });
  });

  it("serves validate of the init bundle from the worker's start-up answer and other bundles live", () => {
    const first = pdp.validate(NORTH_STAR_BUNDLE);
    expect(first).toEqual(engine.validate(NORTH_STAR_BUNDLE));
    expect(pdp.validate({ ...NORTH_STAR_BUNDLE })).toBe(first);
    expect(Object.isFrozen(first)).toBe(true);
    expect(pdp.validate(PERMIT_ALL_BUNDLE)).toEqual(engine.validate(PERMIT_ALL_BUNDLE));
    expect(pdp.validate(BROKEN_BUNDLE)).toEqual(engine.validate(BROKEN_BUNDLE));
    expect(pdp.validate(BROKEN_BUNDLE).valid).toBe(false);
    // Entities are never part of a validation bundle: the strict schema denies them.
    expect(
      pdp.validate({ ...NORTH_STAR_BUNDLE, entities: [] } as typeof NORTH_STAR_BUNDLE),
    ).toEqual(engine.validate({ ...NORTH_STAR_BUNDLE, entities: [] } as typeof NORTH_STAR_BUNDLE));
  });

  it("takes the init shortcut only for the init bundle; every other shape reaches the engine as is", () => {
    const { request, bundle } = allowedCall();
    const reordered = {
      entities: bundle.entities,
      schema: bundle.schema,
      policies: Object.fromEntries(Object.entries(bundle.policies).reverse()),
    };
    const variants: unknown[] = [
      reordered,
      { ...bundle, extra: true },
      { policies: bundle.policies, schema: bundle.schema },
      { ...bundle, entities: undefined },
      { ...bundle, policies: Object.values(bundle.policies) },
      {
        ...bundle,
        policies: { ...bundle.policies, "permit-0002": "permit (principal, action, resource);" },
      },
      { ...bundle, policies: { ...bundle.policies, "permit-0001": 42 } },
      { ...bundle, schema: `${bundle.schema} ` },
    ];
    for (const variant of variants) {
      const asBundle = variant as AuthorizationBundle;
      expect(pdp.authorize(request, asBundle)).toEqual(engine.authorize(request, asBundle));
    }
    expect(pdp.authorize(request, reordered as AuthorizationBundle).decision).toBe("allow");
    expect(pdp.authorize(request, variants[1] as AuthorizationBundle).errors[0]?.code).toBe(
      "invalid_bundle",
    );
    expect(pdp.status()).toEqual({
      state: "ready",
      respawns: 0,
      consecutiveFailures: 0,
      halfOpenAttempts: 0,
    });
  });

  it("exposes the same engine info and is a PolicyEngine structurally", () => {
    expect(pdp.info).toEqual(engine.info);
    expect(Object.isFrozen(pdp.info)).toBe(true);
    const asEngine: PolicyEngine = pdp;
    expect(typeof asEngine.authorize).toBe("function");
    expect(typeof asEngine.validate).toBe("function");
    expect(Object.isFrozen(pdp)).toBe(true);
  });

  it("refuses a malformed configuration synchronously, naming only the field", () => {
    const workerPath = workerPaths().worker;
    const cases: [unknown, string][] = [
      [undefined, "config"],
      [null, "config"],
      ["x", "config"],
      [{ workerPath }, "bundle"],
      [{ bundle: NORTH_STAR_BUNDLE, workerPath: 42 }, "workerPath"],
      [{ bundle: NORTH_STAR_BUNDLE, workerPath: "" }, "workerPath"],
      [{ bundle: NORTH_STAR_BUNDLE, workerPath: "./relative/worker.mjs" }, "workerPath"],
      [
        { bundle: NORTH_STAR_BUNDLE, workerPath: new URL("data:text/javascript,process.exit(0)") },
        "workerPath",
      ],
      [
        Object.defineProperty({ workerPath }, "bundle", {
          enumerable: true,
          get: () => {
            throw new Error("SECRET");
          },
        }),
        "config",
      ],
      [
        new Proxy(
          { bundle: NORTH_STAR_BUNDLE, workerPath },
          {
            ownKeys: () => {
              throw new Error("SECRET");
            },
          },
        ),
        "config",
      ],
      [{ bundle: NORTH_STAR_BUNDLE, workerPath, authorizeTimeoutMs: 10 }, "authorizeTimeoutMs"],
      [
        { bundle: NORTH_STAR_BUNDLE, workerPath, maxConsecutiveFailures: 0 },
        "maxConsecutiveFailures",
      ],
      [{ bundle: NORTH_STAR_BUNDLE, workerPath, workerMemoryMb: 1 }, "workerMemoryMb"],
      [{ bundle: NORTH_STAR_BUNDLE, workerPath, startupTimeoutMs: 1 }, "startupTimeoutMs"],
      [{ bundle: NORTH_STAR_BUNDLE, workerPath, extra: true }, "extra"],
      [{ bundle: { policies: NORTH_STAR_BUNDLE.policies }, workerPath }, "bundle.schema"],
      [
        { bundle: { ...NORTH_STAR_BUNDLE, policies: { "bad id!": "x" } }, workerPath },
        "bundle.policies",
      ],
      [
        {
          bundle: { ...NORTH_STAR_BUNDLE, policies: { "secret-policy-id": { nested: 1 } } },
          workerPath,
        },
        "bundle.policies",
      ],
    ];
    for (const [config, field] of cases) {
      let thrown: unknown;
      try {
        void createEnforcementPdp(config as Parameters<typeof createEnforcementPdp>[0]);
      } catch (error: unknown) {
        thrown = error;
      }
      expect(thrown, field).toBeInstanceOf(PepError);
      if (thrown instanceof PepError) {
        expect(thrown.code).toBe("invalid_config");
        expect(thrown.message).toBe(`invalid_config: ${field}`);
        expect(thrown.message).not.toContain("secret-policy-id");
        expect(thrown.message).not.toContain("SECRET");
      }
    }
  });

  it("rejects a bundle the worker's Cedar does not accept, and a worker that never becomes ready", async () => {
    await expect(
      createEnforcementPdp({ bundle: BROKEN_BUNDLE, workerPath: workerPaths().worker }),
    ).rejects.toMatchObject({ code: "invalid_config", message: "invalid_config: bundle" });
    await expect(
      createEnforcementPdp({
        bundle: NORTH_STAR_BUNDLE,
        workerPath: new URL("./does-not-exist.mjs", import.meta.url),
      }),
    ).rejects.toMatchObject({ code: "worker_unavailable", message: "worker_unavailable" });
  });

  it("fails closed on input that is not plain data, without calling the worker or throwing", () => {
    const { request, bundle } = allowedCall();
    const withGetter = Object.defineProperty({ ...request }, "context", {
      enumerable: true,
      get: () => request.context,
    });
    const trapped = new Proxy(bundle, {
      ownKeys: () => {
        throw new Error("trap");
      },
    });
    const denied = pdp.authorize(withGetter, bundle);
    expect(denied.decision).toBe("deny");
    expect(denied.errors[0]?.code).toBe("invalid_request");
    expect(denied.errors[0]?.message).toBe(PEP_MESSAGES.notPlainData);
    expect(denied.errors[0]?.path).toBe("context");
    const withGetterBundle = Object.defineProperty({ ...bundle }, "entities", {
      enumerable: true,
      get: () => bundle.entities,
    });
    expect(pdp.authorize(request, withGetterBundle).errors[0]?.code).toBe("invalid_bundle");
    expect(pdp.validate(withGetterBundle).errors[0]?.code).toBe("invalid_bundle");
    // A throwing Proxy trap escapes the snapshot; policy-engine and the PEP both turn it into
    // an engine_error deny instead of throwing.
    const trappedDecision = pdp.authorize(request, trapped);
    expect(trappedDecision.decision).toBe("deny");
    expect(trappedDecision.errors[0]?.code).toBe("engine_error");
    expect(trappedDecision.errors[0]?.message).toBe(PEP_MESSAGES.engineFailure);
    expect(trappedDecision.errors[0]?.message).not.toContain("trap");
    expect(pdp.validate(trapped).errors[0]?.code).toBe("engine_error");
    expect(engine.authorize(request, trapped).errors[0]?.code).toBe("engine_error");
    expect(engine.authorize(withGetter, bundle).errors[0]?.code).toBe("invalid_request");
    expect(pdp.status()).toEqual({
      state: "ready",
      respawns: 0,
      consecutiveFailures: 0,
      halfOpenAttempts: 0,
    });
  });

  it("after close every answer is a deny, and close is idempotent", async () => {
    const closing = await realPdp();
    const { request, bundle } = allowedCall();
    expect(closing.authorize(request, bundle).decision).toBe("allow");
    await closing.close();
    await closing.close();
    expect(closing.status().state).toBe("closed");
    const denied = closing.authorize(request, bundle);
    expect(denied).toEqual({
      decision: "deny",
      reasons: [],
      errors: [{ code: "engine_error", severity: "error", message: PEP_MESSAGES.closed }],
    });
    expect(closing.validate(NORTH_STAR_BUNDLE).valid).toBe(false);
    await expect(closing.whenReady()).resolves.toBeUndefined();
  });

  it("defaults the worker path to the package's dist/worker.mjs, which the build script produces", () => {
    const path = fileURLToPath(defaultWorkerPath());
    expect(path.endsWith("/packages/pep/dist/worker.mjs")).toBe(true);
    expect(path).not.toContain("/src/");
  });
});
