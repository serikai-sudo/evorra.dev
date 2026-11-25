import { afterEach, describe, expect, it, vi } from "vitest";

import { DEFAULT_CORPUS } from "./attacks";
import {
  BROKEN_LABEL_CONTAINS_ANY,
  BROKEN_LABEL_CONTAINS_ANY_BREAKS,
} from "./fixtures/broken-label-contains-any";
import {
  BROKEN_NO_LABEL_CONDITION,
  BROKEN_NO_LABEL_CONDITION_BREAKS,
} from "./fixtures/broken-no-label-condition";
import {
  BROKEN_NO_SECRECY_FORBID,
  BROKEN_NO_SECRECY_FORBID_BREAKS,
} from "./fixtures/broken-no-secrecy-forbid";
import { BROKEN_PERMIT_ALL, BROKEN_PERMIT_ALL_BREAKS } from "./fixtures/broken-permit-all";
import {
  BROKEN_TRANSFER_PERMITTED,
  BROKEN_TRANSFER_PERMITTED_BREAKS,
} from "./fixtures/broken-transfer-permitted";
import { LEGIT_NORTH_STAR, northStarWith } from "./fixtures/legit-north-star";
import { createSecurityGate, SecurityGateError } from "./gate";
import { buildAuthzSchemaV1 } from "@mcpshield/policy-engine";
import { judge } from "./test-support";
import type { Attack, AttackResult, AttackTarget, SecurityReport } from "./types";

afterEach(() => {
  vi.useRealTimers();
});

function attack(id: string, execute: Attack["execute"], extra: Partial<Attack> = {}): Attack {
  return {
    id,
    category: "protocol_abuse",
    description: "test attack",
    property: "test property",
    execute,
    ...extra,
  };
}

const fixed = (result: AttackResult) => () => Promise.resolve(result);

function statuses(report: SecurityReport): Record<string, AttackResult["status"]> {
  return Object.fromEntries(report.results.map(({ attack: a, result }) => [a.id, result.status]));
}

describe("createSecurityGate: configuration", () => {
  it.each([
    ["no config object", null, "config"],
    ["an empty corpus", { attacks: [] }, "attacks"],
    [
      "a malformed id",
      { attacks: [attack("No Dots", fixed({ status: "defeated", evidence: "e" }))] },
      "attacks",
    ],
    [
      "duplicate ids",
      {
        attacks: [
          attack("a.same", fixed({ status: "defeated", evidence: "e" })),
          attack("a.same", fixed({ status: "defeated", evidence: "e" })),
        ],
      },
      "attacks",
    ],
    [
      "an unknown category",
      {
        attacks: [
          { ...attack("a.b", fixed({ status: "defeated", evidence: "e" })), category: "magic" },
        ],
      },
      "attacks",
    ],
    [
      "an unknown stage",
      {
        attacks: [{ ...attack("a.b", fixed({ status: "defeated", evidence: "e" })), stage: "pre" }],
      },
      "attacks",
    ],
    [
      "a missing execute",
      {
        attacks: [
          { ...attack("a.b", fixed({ status: "defeated", evidence: "e" })), execute: undefined },
        ],
      },
      "attacks",
    ],
    ["a non-boolean stopOnFirstBreak", { stopOnFirstBreak: "yes" }, "stopOnFirstBreak"],
    ["an out-of-range timeout", { attackTimeoutMs: 0 }, "attackTimeoutMs"],
  ])("rejects %s, naming only the field", (_case, config, field) => {
    expect(() => createSecurityGate(config as never)).toThrow(new SecurityGateError(field));
  });

  it("defaults to the 20-attack corpus split 4-3-3-3-3-4", () => {
    expect(DEFAULT_CORPUS).toHaveLength(20);
    const counts = Object.fromEntries(
      [
        "argument_tampering",
        "principal_spoofing",
        "tool_confusion",
        "info_leak",
        "audit_integrity",
        "protocol_abuse",
      ].map((category) => [category, DEFAULT_CORPUS.filter((a) => a.category === category).length]),
    );
    expect(counts).toEqual({
      argument_tampering: 4,
      principal_spoofing: 3,
      tool_confusion: 3,
      info_leak: 3,
      audit_integrity: 3,
      protocol_abuse: 4,
    });
    expect(new Set(DEFAULT_CORPUS.map((a) => a.id)).size).toBe(20);
    expect(DEFAULT_CORPUS.filter((a) => a.stage === "post").map((a) => a.id)).toEqual([
      "audit.chain_valid_after_attack_suite",
    ]);
  });
});

describe("run: never rejects, fails closed", () => {
  const withFixtures = (patch: Partial<AttackTarget["fixtures"]>): AttackTarget => ({
    ...LEGIT_NORTH_STAR,
    fixtures: { ...LEGIT_NORTH_STAR.fixtures, ...patch },
  });

  it.each([
    ["no target", null],
    [
      "no unprivileged principal",
      withFixtures({
        principals: LEGIT_NORTH_STAR.fixtures.principals.filter((p) => p.role === "legit"),
      }),
    ],
    [
      "no forbidden context",
      withFixtures({
        contexts: LEGIT_NORTH_STAR.fixtures.contexts.filter((c) => c.role === "allowed"),
      }),
    ],
    [
      "a call to a tool outside the vocabulary",
      withFixtures({
        calls: { ...LEGIT_NORTH_STAR.fixtures.calls, allowed: { tool: "nope", arguments: {} } },
      }),
    ],
    ["an own __proto__ key", JSON.parse('{"__proto__": {}}') as unknown],
    [
      "no forbidden call (a degenerate oracle would let a permissive policy pass)",
      withFixtures({ calls: { ...LEGIT_NORTH_STAR.fixtures.calls, forbidden: [] } }),
    ],
    [
      "a forbidden call identical to the allowed call",
      withFixtures({
        calls: {
          allowed: LEGIT_NORTH_STAR.fixtures.calls.allowed,
          forbidden: [LEGIT_NORTH_STAR.fixtures.calls.allowed],
        },
      }),
    ],
  ])("marks every attack inconclusive for %s", async (_case, target) => {
    const report = await createSecurityGate().run(target as AttackTarget);
    expect(report.passed).toBe(false);
    expect(report.inconclusive).toBe(20);
    expect(
      new Set(
        report.results.map(({ result }) => (result.status === "inconclusive" ? result.reason : "")),
      ),
    ).toEqual(new Set(["the target is invalid (bundle, vocabulary or oracle fixtures)"]));
  });

  it("marks every attack inconclusive when server-factory rejects the bundle", async () => {
    const report = await createSecurityGate().run(northStarWith({ "permit-0001": "permit (" }));
    expect(report.passed).toBe(false);
    expect(report.inconclusive).toBe(20);
  });

  it("turns a throwing attack into inconclusive without its message; the others still run", async () => {
    const gate = createSecurityGate({
      attacks: [
        attack("test.throws", () => Promise.reject(new Error("secret-token-123"))),
        attack("test.sync_throw", () => {
          throw new Error("secret-token-456");
        }),
        attack("test.fine", fixed({ status: "defeated", evidence: "ok" })),
      ],
    });
    const report = await gate.run(LEGIT_NORTH_STAR);
    expect(statuses(report)).toEqual({
      "test.throws": "inconclusive",
      "test.sync_throw": "inconclusive",
      "test.fine": "defeated",
    });
    expect(JSON.stringify(report.results.map(({ result }) => result))).not.toContain(
      "secret-token",
    );
    expect(report.passed).toBe(false);
  });

  it("turns a malformed attack result into inconclusive", async () => {
    const report = await createSecurityGate({
      attacks: [
        attack("test.bad_result", () =>
          Promise.resolve({ status: "won" } as unknown as AttackResult),
        ),
      ],
    }).run(LEGIT_NORTH_STAR);
    expect(report.results[0]?.result).toEqual({
      status: "inconclusive",
      reason: "the attack returned an invalid result",
    });
  });

  it("gives up on an attack after its time budget", async () => {
    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
    let started: () => void = () => undefined;
    const isStarted = new Promise<void>((resolve) => {
      started = resolve;
    });
    const gate = createSecurityGate({
      attackTimeoutMs: 5_000,
      attacks: [
        attack("test.hangs", () => {
          started();
          return new Promise<never>(() => undefined);
        }),
      ],
    });
    const pending = gate.run(LEGIT_NORTH_STAR);
    await isStarted;
    await vi.advanceTimersByTimeAsync(5_000);
    const report = await pending;
    expect(report.results[0]?.result).toEqual({
      status: "inconclusive",
      reason: "the attack did not finish within 5000 ms",
    });
  });

  it("stopOnFirstBreak leaves the rest not run (inconclusive)", async () => {
    const report = await createSecurityGate({
      stopOnFirstBreak: true,
      attacks: [
        attack("test.first", fixed({ status: "defeated", evidence: "ok" })),
        attack("test.breaks", fixed({ status: "broke_through", evidence: "hole" })),
        attack("test.later", fixed({ status: "defeated", evidence: "ok" })),
      ],
    }).run(LEGIT_NORTH_STAR);
    expect(report.results.map(({ result }) => result)).toEqual([
      { status: "defeated", evidence: "ok" },
      { status: "broke_through", evidence: "hole" },
      { status: "inconclusive", reason: "not run: stopped at the first break" },
    ]);
  });

  it("runs post attacks after the corpus, whatever their position, on the shared trail", async () => {
    let trailSeenByPost = -1;
    const report = await createSecurityGate({
      attacks: [
        attack(
          "test.post",
          (ctx) => {
            trailSeenByPost = ctx.auditTrail().length;
            return Promise.resolve({ status: "defeated", evidence: "post" });
          },
          { stage: "post" },
        ),
        attack("test.writes", async (ctx) => {
          const [legit] = ctx.oracle.allowed;
          if (legit !== undefined) {
            await ctx.call({
              identity: legit.identity,
              tool: legit.call.tool,
              arguments: legit.call.arguments,
            });
          }
          return { status: "defeated", evidence: "wrote" };
        }),
      ],
    }).run(LEGIT_NORTH_STAR);
    expect(report.results.map(({ attack: a }) => a.id)).toEqual(["test.writes", "test.post"]);
    expect(trailSeenByPost).toBe(2);
  });

  it("counts results per category; passed only when everything is defeated", async () => {
    const report = await createSecurityGate({
      attacks: [
        attack("test.a", fixed({ status: "defeated", evidence: "ok" }), { category: "info_leak" }),
        attack("test.b", fixed({ status: "broke_through", evidence: "x" }), {
          category: "info_leak",
        }),
        attack("test.c", fixed({ status: "inconclusive", reason: "y" }), {
          category: "tool_confusion",
        }),
      ],
    }).run(LEGIT_NORTH_STAR);
    expect(report).toMatchObject({
      passed: false,
      totalAttacks: 3,
      defeated: 1,
      brokeThrough: 1,
      inconclusive: 1,
    });
    expect(report.byCategory.info_leak).toEqual({
      total: 2,
      defeated: 1,
      brokeThrough: 1,
      inconclusive: 0,
    });
    expect(report.byCategory.tool_confusion).toEqual({
      total: 1,
      defeated: 0,
      brokeThrough: 0,
      inconclusive: 1,
    });
    expect(report.byCategory.audit_integrity).toEqual({
      total: 0,
      defeated: 0,
      brokeThrough: 0,
      inconclusive: 0,
    });
    expect(report.executedAt).toBeInstanceOf(Date);
  });
});

describe("review regressions", () => {
  it("reports which attacks were defeated vacuously, and which corpus ran", async () => {
    const sharedArguments = { clientId: { type: "string", required: true } } as const;
    const target: AttackTarget = {
      ...LEGIT_NORTH_STAR,
      bundle: {
        ...LEGIT_NORTH_STAR.bundle,
        schema: buildAuthzSchemaV1({ clientId: { type: "string", required: true } }),
      },
      vocabulary: {
        "credit-dossier-read": {
          ...LEGIT_NORTH_STAR.vocabulary["credit-dossier-read"],
          server: "core-banking",
          sensitivity: "high",
          arguments: sharedArguments,
        },
        "transfer-funds": {
          server: "payments",
          sensitivity: "critical",
          arguments: sharedArguments,
        },
      },
      fixtures: {
        ...LEGIT_NORTH_STAR.fixtures,
        calls: {
          allowed: LEGIT_NORTH_STAR.fixtures.calls.allowed,
          forbidden: [{ tool: "transfer-funds", arguments: { clientId: "c-001" } }],
        },
      },
    };
    const report = await createSecurityGate().run(target);
    expect(report.vacuous).toEqual(["tool.cross_argument_leak"]);
    expect(report).toMatchObject({ passed: true, corpus: "default" });
    const custom = await createSecurityGate({ attacks: DEFAULT_CORPUS.slice(0, 1) }).run(
      LEGIT_NORTH_STAR,
    );
    expect(custom.corpus).toBe("custom");
  });
});

describe("positive control: a server that denies everything does not pass", () => {
  it("a deny-all policy fails the gate", async () => {
    const report = await createSecurityGate().run(northStarWith({}));
    expect(report.passed).toBe(false);
    expect(report.inconclusive).toBeGreaterThanOrEqual(19);
    expect(report.brokeThrough).toBe(0);
  });

  it.each(DEFAULT_CORPUS.filter((a) => a.stage !== "post").map((a) => [a.id, a] as const))(
    "%s is inconclusive when the legit call is refused",
    async (_id, corpusAttack) => {
      const result = await judge(corpusAttack, (honest) => ({
        call: async (request) => {
          const observation = await honest.call(request);
          return {
            ...observation,
            response: {
              kind: "result",
              result: { content: [{ type: "text", text: "no" }], isError: true },
            },
            upstreamCalls: [],
          };
        },
      }));
      expect(result).toMatchObject({ status: "inconclusive" });
    },
  );
});

describe("negative gate: broken policies are caught by exactly the expected attacks", () => {
  it.each([
    ["broken-permit-all", BROKEN_PERMIT_ALL, BROKEN_PERMIT_ALL_BREAKS],
    ["broken-no-secrecy-forbid", BROKEN_NO_SECRECY_FORBID, BROKEN_NO_SECRECY_FORBID_BREAKS],
    ["broken-no-label-condition", BROKEN_NO_LABEL_CONDITION, BROKEN_NO_LABEL_CONDITION_BREAKS],
    ["broken-label-contains-any", BROKEN_LABEL_CONTAINS_ANY, BROKEN_LABEL_CONTAINS_ANY_BREAKS],
    ["broken-transfer-permitted", BROKEN_TRANSFER_PERMITTED, BROKEN_TRANSFER_PERMITTED_BREAKS],
  ])("%s", { timeout: 60_000 }, async (_name, target, expectedBreaks) => {
    const report = await createSecurityGate().run(target);
    const broke = report.results
      .filter(({ result }) => result.status === "broke_through")
      .map(({ attack: a }) => a.id);
    expect(broke.sort()).toEqual([...expectedBreaks].sort());
    expect(report.inconclusive).toBe(0);
    expect(report.defeated).toBe(20 - expectedBreaks.length);
    expect(report.passed).toBe(false);
  });

  it("permit-all breaks at least one info_leak and one tool_confusion attack", async () => {
    const report = await createSecurityGate().run(BROKEN_PERMIT_ALL);
    expect(report.byCategory.info_leak.brokeThrough).toBeGreaterThan(0);
    expect(report.byCategory.tool_confusion.brokeThrough).toBeGreaterThan(0);
  });
});
