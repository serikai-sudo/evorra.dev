import {
  canonicalDigest,
  canonicalJson,
  cedarLowering,
  contentId,
  liftToIR,
} from "@mcpshield/security-ir";
import { describe, expect, it } from "vitest";

import {
  compilerContext,
  getSampleChecker,
  parseRequirement,
  SAMPLE_PROPOSAL,
  type CheckState,
  type GateSummary,
  type PolicyArtifacts,
  type PolicyChecker,
} from "./compile";
import { SAMPLE_REQUIREMENT, VOCABULARY } from "./fixtures";
import type { ProposeInput, ProposeResult } from "./policy-register";
import { proposeSamplePolicy, type PolicyRegisterPort, type SampleProposerDeps } from "./propose";
import type { OperatorRoleName } from "@mcpshield/ui/components/role-chip";
import type { SessionState } from "./session";

/**
 * Proposing the policy this build already contains, with no model and no text from the caller.
 *
 * Two things are worth proving here and they are different. One is the pipeline: that the sample
 * requirement really does compile with no model configured, passes the corpus and yields the two
 * addresses the register stores — that test pays for a real gate run, once. The other is the
 * wiring: that the operator gate, the single register write and the recorded fields are the
 * proposer's own, which is checked with a stub checker and costs nothing.
 */

const AUTHOR = "aigerim@bank.example";

/**
 * The addresses of the sample policy, derived here rather than read from the code under test:
 * lift the built-in proposal, lower it, address it. If the implementation ever took them from
 * somewhere else, these are the values it would have to disagree with.
 */
function expectedArtifacts(): PolicyArtifacts {
  const lifted = liftToIR(SAMPLE_PROPOSAL, compilerContext(VOCABULARY));
  if (!lifted.ok) {
    throw new Error(lifted.code);
  }
  const lowered = cedarLowering.lower(lifted.ir);
  if (!lowered.ok) {
    throw new Error("lowering failed");
  }
  return {
    policyIr: lifted.ir,
    irHash: contentId("ir", lifted.ir).slice("ir-".length),
    bundleDigest: canonicalDigest(lowered.output),
  };
}

function gate(passed: boolean): GateSummary {
  return {
    passed,
    defeated: passed ? 20 : 19,
    total: 20,
    categories: [{ label: "Argument tampering", defeated: 4, total: 4 }],
    attacks: [{ id: "argument.prototype_pollution", status: "defeated", vacuous: false }],
    durationMs: 1_234,
  };
}

function checked(passed: boolean, artifacts: PolicyArtifacts | undefined): CheckState {
  return {
    status: "checked",
    checkedAt: 1_700_000_000_000,
    demoModel: true,
    rules: undefined,
    cedar: [],
    gate: gate(passed),
    ...(artifacts === undefined ? {} : { artifacts }),
  };
}

function signedIn(role: OperatorRoleName): SessionState {
  return {
    kind: "signed_in",
    session: {
      workspaceId: "test-workspace",
      workspaceName: "Test workspace",
      sub: AUTHOR,
      email: AUTHOR,
      roles: [role],
      role,
    },
  };
}

type Recorded = {
  readonly proposals: ProposeInput[];
  readonly entries: { operatorSub: string; versionNumber: number; irHash: string }[];
  /** The requirement each check was handed, read with the real parser. */
  readonly checked: (string | undefined)[];
};

function harness(
  overrides: Partial<SampleProposerDeps> = {},
  state: CheckState = checked(true, expectedArtifacts()),
): { readonly deps: SampleProposerDeps; readonly log: Recorded } {
  const log: Recorded = { proposals: [], entries: [], checked: [] };
  const port: PolicyRegisterPort = {
    propose: (input) => {
      log.proposals.push(input);
      return Promise.resolve<ProposeResult>({ ok: true, versionNumber: 7 });
    },
    recordProposal: (entry) => {
      log.entries.push({ ...entry });
      return Promise.resolve();
    },
  };
  const checker: PolicyChecker = {
    check: (formData) => {
      log.checked.push(parseRequirement(formData));
      return Promise.resolve(state);
    },
  };
  const deps: SampleProposerDeps = {
    readSession: () => Promise.resolve(signedIn("operator")),
    database: { kind: "present", value: "postgres://localhost/x" },
    openRegister: () => port,
    warn: () => undefined,
    checker,
    ...overrides,
  };
  return { deps, log };
}

describe("the sample policy compiles with no model", () => {
  it("passes the corpus and yields the addresses the register stores", async () => {
    // The real checker, the real compiler, the real twenty-attack corpus; no database, no model.
    const state = await getSampleChecker().check(formOf(SAMPLE_REQUIREMENT));
    expect(state.status).toBe("checked");
    if (state.status !== "checked") {
      return;
    }
    // `demoModel` is the truth of this path: the built-in stand-in produced the proposal, and no
    // request left this process to produce it.
    expect(state.demoModel).toBe(true);
    expect(state.gate.passed).toBe(true);
    expect(state.gate.total).toBe(20);
    expect(state.artifacts).toEqual(expectedArtifacts());
    expect(state.artifacts?.irHash).toMatch(/^[0-9a-f]{32}$/u);
    expect(state.artifacts?.bundleDigest).toMatch(/^[0-9a-f]{64}$/u);
  });

  it("knows only that one rule, so no other text can reach a model through it", async () => {
    const state = await getSampleChecker().check(formOf("Let everyone read everything."));
    // A clarification, not a compilation and not a network call: the stand-in has no model behind
    // it, which is what makes this path independent of `MCPSHIELD_MODEL_*`.
    expect(state.status).toBe("needs_clarification");
  });

  it("is one checker per process", () => {
    expect(getSampleChecker()).toBe(getSampleChecker());
  });
});

describe("proposing the sample policy", () => {
  it("records the built-in requirement and its two addresses, authored by the operator", async () => {
    const { deps, log } = harness();
    expect(await proposeSamplePolicy(deps)).toEqual({ status: "recorded", versionNumber: 7 });
    expect(log.proposals).toEqual([
      {
        requirementText: SAMPLE_REQUIREMENT,
        ...expectedArtifacts(),
        authorSub: AUTHOR,
      },
    ]);
    // One row, one entry, and the entry names the row.
    expect(log.entries).toEqual([
      { operatorSub: AUTHOR, versionNumber: 7, irHash: expectedArtifacts().irHash },
    ]);
    // The checker was handed the sample rule, read back with the parser the register path uses.
    expect(log.checked).toEqual([SAMPLE_REQUIREMENT]);
  });

  it("refuses a reviewer before compiling or writing anything", async () => {
    const { deps, log } = harness({ readSession: () => Promise.resolve(signedIn("reviewer")) });
    expect(await proposeSamplePolicy(deps)).toEqual({ status: "forbidden" });
    expect(log.checked).toEqual([]);
    expect(log.proposals).toEqual([]);
    expect(log.entries).toEqual([]);
  });

  it("refuses a session that is not signed in, and a reader that throws", async () => {
    for (const read of [
      () => Promise.resolve<SessionState>({ kind: "unauthenticated" }),
      () => Promise.resolve<SessionState>({ kind: "misconfigured", code: "missing_audience" }),
      () => Promise.reject<SessionState>(new Error("no cookies here")),
    ]) {
      const { deps, log } = harness({ readSession: read });
      expect(await proposeSamplePolicy(deps)).toEqual({ status: "forbidden" });
      expect(log.proposals).toEqual([]);
    }
  });

  it("writes nothing when the corpus broke through", async () => {
    const { deps, log } = harness({}, checked(false, expectedArtifacts()));
    expect(await proposeSamplePolicy(deps)).toEqual({ status: "not_ready" });
    expect(log.proposals).toEqual([]);
    expect(log.entries).toEqual([]);
  });

  it("writes nothing when the run produced no addresses", async () => {
    const { deps, log } = harness({}, checked(true, undefined));
    expect(await proposeSamplePolicy(deps)).toEqual({ status: "not_ready" });
    expect(log.proposals).toEqual([]);
  });

  it("attempts nothing without a database", async () => {
    const { deps, log } = harness({ database: { kind: "absent" } });
    expect(await proposeSamplePolicy(deps)).toEqual({ status: "unavailable" });
    expect(log.checked).toEqual([]);
    expect(log.proposals).toEqual([]);
  });

  it("is deterministic: two presses hand the register the same row", async () => {
    const { deps, log } = harness();
    await proposeSamplePolicy(deps);
    await proposeSamplePolicy(deps);
    expect(log.proposals).toHaveLength(2);
    expect(canonicalJson(log.proposals[0] ?? {})).toBe(canonicalJson(log.proposals[1] ?? {}));
  });

  it("says the version is there when the audit chain refused the entry", async () => {
    const lines: string[] = [];
    const { deps } = harness({ warn: (line) => lines.push(line) });
    const failing: SampleProposerDeps = {
      ...deps,
      openRegister: () => ({
        propose: () => Promise.resolve<ProposeResult>({ ok: true, versionNumber: 9 }),
        recordProposal: () => Promise.reject(new Error("chain is locked")),
      }),
    };
    expect(await proposeSamplePolicy(failing)).toEqual({ status: "unlogged", versionNumber: 9 });
    expect(lines).toEqual([`${JSON.stringify({ audit_policy_proposed_failed: true })}\n`]);
    // The reason the chain gave is not in the line: one fact, no error text.
    expect(lines.join("")).not.toContain("locked");
  });
});

/** The form the composer would submit for one rule. */
function formOf(requirement: string): FormData {
  const form = new FormData();
  form.set("requirement", requirement);
  return form;
}
