import { describe, expect, it } from "vitest";

import type { CheckState, GateSummary, PolicyArtifacts } from "./compile";
import type { ProposeInput, ProposeResult } from "./policy-register";
import {
  createPolicyProposer,
  policyAuthor,
  type PolicyRegisterPort,
  type ProposerDeps,
} from "./propose";
import type { OperatorRoleName } from "@mcpshield/ui/components/role-chip";
import type { SessionState } from "./session";

/**
 * Who may change the register, and what has to be true before a row is written.
 *
 * Every dependency is injected, so these are the decisions and nothing else: no cookies, no
 * Postgres, no compiler. The run through the real compiler, the real gate and a real register is
 * `propose.integration.test.ts`, outside the gate.
 */

const AUTHOR = "aigerim@bank.example";
const IR_HASH = "a".repeat(32);
const BUNDLE_DIGEST = "b".repeat(64);
const REQUIREMENT = "Credit officers may read the dossier of clients in their own branch.";

const ARTIFACTS: PolicyArtifacts = { irHash: IR_HASH, bundleDigest: BUNDLE_DIGEST };

function gate(passed: boolean): GateSummary {
  return {
    passed,
    defeated: passed ? 20 : 19,
    total: 20,
    categories: [{ label: "Argument tampering", defeated: passed ? 4 : 3, total: 4 }],
    attacks: [{ id: "argument.prototype_pollution", status: "defeated", vacuous: false }],
    durationMs: 1_234,
  };
}

/** No default for `artifacts`: passing `undefined` to a defaulted parameter uses the default. */
function passing(artifacts: PolicyArtifacts | undefined): CheckState {
  return {
    status: "checked",
    checkedAt: 1_700_000_000_000,
    demoModel: true,
    rules: undefined,
    cedar: [{ id: "permit-0001", text: "permit(principal, action, resource);" }],
    gate: gate(true),
    ...(artifacts === undefined ? {} : { artifacts }),
  };
}

/** A check that finished and was broken through: it compiled, so it has addresses. */
function failingGate(): CheckState {
  return {
    status: "checked",
    checkedAt: 1_700_000_000_000,
    demoModel: true,
    rules: undefined,
    cedar: [],
    gate: gate(false),
    artifacts: ARTIFACTS,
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
  checks: number;
  readonly warnings: string[];
};

function harness(
  overrides: Partial<ProposerDeps> = {},
  register: Partial<PolicyRegisterPort> = {},
): { readonly deps: ProposerDeps; readonly log: Recorded } {
  const log: Recorded = { proposals: [], entries: [], checks: 0, warnings: [] };
  const port: PolicyRegisterPort = {
    propose: (input) => {
      log.proposals.push(input);
      return Promise.resolve<ProposeResult>({ ok: true, versionNumber: 7 });
    },
    recordProposal: (entry) => {
      log.entries.push({ ...entry });
      return Promise.resolve();
    },
    ...register,
  };
  const deps: ProposerDeps = {
    readSession: () => Promise.resolve(signedIn("operator")),
    database: { kind: "present", value: "postgres://localhost/x" },
    check: () => {
      log.checks += 1;
      return Promise.resolve(passing(ARTIFACTS));
    },
    parseRequirement: () => REQUIREMENT,
    openRegister: () => port,
    warn: (line) => log.warnings.push(line),
    ...overrides,
  };
  return { deps, log };
}

const FORM = new FormData();

describe("who may propose", () => {
  it("takes an operator and an admin", async () => {
    for (const role of ["operator", "admin"] as const) {
      const { deps, log } = harness({ readSession: () => Promise.resolve(signedIn(role)) });
      expect(await createPolicyProposer(deps).propose(FORM), role).toEqual({
        status: "recorded",
        versionNumber: 7,
      });
      expect(log.proposals).toHaveLength(1);
    }
  });

  it("refuses a reviewer, and refuses before compiling or writing anything", async () => {
    const { deps, log } = harness({ readSession: () => Promise.resolve(signedIn("reviewer")) });
    expect(await createPolicyProposer(deps).propose(FORM)).toEqual({ status: "forbidden" });
    // Not one of these happened: a reviewer learns nothing from this screen, not even how long a
    // run takes or whether the register answers.
    expect(log.checks).toBe(0);
    expect(log.proposals).toEqual([]);
    expect(log.entries).toEqual([]);
  });

  it("refuses every session that is not signed in", async () => {
    for (const state of [
      { kind: "unauthenticated" },
      { kind: "misconfigured", code: "missing_audience" },
    ] as const) {
      const { deps, log } = harness({ readSession: () => Promise.resolve(state) });
      expect(await createPolicyProposer(deps).propose(FORM), state.kind).toEqual({
        status: "forbidden",
      });
      expect(log.checks).toBe(0);
    }
  });
});

describe("what has to be true before a row is written", () => {
  it("writes nothing when the submitted text is not a rule", async () => {
    const { deps, log } = harness({ parseRequirement: () => undefined });
    expect(await createPolicyProposer(deps).propose(FORM)).toEqual({ status: "invalid" });
    expect(log.checks).toBe(0);
    expect(log.proposals).toEqual([]);
  });

  it("writes nothing with no register configured", async () => {
    for (const database of [
      { kind: "absent" },
      { kind: "invalid", code: "invalid_database_url" },
    ] as const) {
      const { deps, log } = harness({ database });
      expect(await createPolicyProposer(deps).propose(FORM), database.kind).toEqual({
        status: "unavailable",
      });
      expect(log.checks).toBe(0);
      expect(log.proposals).toEqual([]);
    }
  });

  it("runs the check again on this press and writes nothing unless it passes", async () => {
    const states: readonly CheckState[] = [
      { status: "rejected", codes: ["unknown_reference"] },
      { status: "needs_clarification", questions: ["Which branch?"] },
      failingGate(),
      // A pass with no addresses: there is nothing to record, so nothing is recorded.
      passing(undefined),
    ];
    for (const state of states) {
      const { deps, log } = harness({ check: () => Promise.resolve(state) });
      expect(await createPolicyProposer(deps).propose(FORM), state.status).toEqual({
        status: "not_ready",
      });
      expect(log.proposals).toEqual([]);
      expect(log.entries).toEqual([]);
    }
  });

  it("passes a busy, invalid or unavailable check through under its own name", async () => {
    // A builder that could not run is not a rule that failed its checks. Calling it `not_ready`
    // would send the operator to rewrite a rule that may be perfectly good.
    for (const status of ["busy", "invalid", "unavailable"] as const) {
      const { deps, log } = harness({ check: () => Promise.resolve({ status }) });
      expect(await createPolicyProposer(deps).propose(FORM), status).toEqual({ status });
      expect(log.proposals).toEqual([]);
    }
  });

  it("records the addresses from this run, and the author from the session", async () => {
    const { deps, log } = harness();
    await createPolicyProposer(deps).propose(FORM);
    expect(log.checks).toBe(1);
    expect(log.proposals).toEqual([
      {
        requirementText: REQUIREMENT,
        irHash: IR_HASH,
        bundleDigest: BUNDLE_DIGEST,
        authorSub: AUTHOR,
      },
    ]);
  });

  it("never names an approver, an instant or a signature", async () => {
    const { deps, log } = harness();
    await createPolicyProposer(deps).propose(FORM);
    const [proposal] = log.proposals;
    // Four eyes is the point: the operator pressing the button is one pair, not two.
    expect(Object.keys(proposal ?? {}).sort()).toEqual([
      "authorSub",
      "bundleDigest",
      "irHash",
      "requirementText",
    ]);
  });
});

describe("the register refusing the row", () => {
  it("says the register refused it, and writes no audit entry", async () => {
    const { deps, log } = harness(
      {},
      { propose: () => Promise.resolve({ ok: false, code: "rejected" }) },
    );
    expect(await createPolicyProposer(deps).propose(FORM)).toEqual({ status: "rejected" });
    expect(log.entries).toEqual([]);
  });

  it("claims nothing was recorded only when the write never reached the register", async () => {
    // Both of these are refused before the insert, so there is certainly no row.
    for (const code of ["invalid_input", "exhausted"] as const) {
      const { deps, log } = harness({}, { propose: () => Promise.resolve({ ok: false, code }) });
      expect(await createPolicyProposer(deps).propose(FORM), code).toEqual({
        status: "unavailable",
      });
      expect(log.entries).toEqual([]);
    }
  });

  it("says unconfirmed, not unavailable, when the write gave no answer", async () => {
    // A connection lost at COMMIT lands here, and the row may be in the register. Telling the
    // operator nothing was recorded is how the same rule ends up stored twice.
    const { deps, log } = harness(
      {},
      { propose: () => Promise.resolve({ ok: false, code: "unavailable" }) },
    );
    expect(await createPolicyProposer(deps).propose(FORM)).toEqual({ status: "unconfirmed" });
    expect(log.entries).toEqual([]);
  });
});

describe("the gate both actions of the screen share", () => {
  it("answers with the operator who may write, and with nobody otherwise", async () => {
    for (const role of ["operator", "admin"] as const) {
      await expect(
        policyAuthor(() => Promise.resolve(signedIn(role))),
        role,
      ).resolves.toMatchObject({ sub: AUTHOR, role });
    }
    for (const state of [
      signedIn("reviewer"),
      { kind: "unauthenticated" },
      { kind: "misconfigured", code: "missing_audience" },
    ] as const) {
      await expect(
        policyAuthor(() => Promise.resolve(state)),
        state.kind,
      ).resolves.toBeUndefined();
    }
  });

  it("answers with nobody when the session cannot be read at all", async () => {
    // `cookies()` throws outside a request, and a reader that throws is not a role. The compile
    // action is a POST endpoint with no middleware in front of it, so this is its whole defence.
    await expect(
      policyAuthor(() => Promise.reject(new Error("cookies() outside a request"))),
    ).resolves.toBeUndefined();
    await expect(
      policyAuthor(() => {
        throw new Error("sync");
      }),
    ).resolves.toBeUndefined();
  });
});

describe("the audit chain", () => {
  it("takes the entry after the row, naming the version and the policy", async () => {
    const { deps, log } = harness();
    await createPolicyProposer(deps).propose(FORM);
    expect(log.entries).toEqual([{ operatorSub: AUTHOR, versionNumber: 7, irHash: IR_HASH }]);
    expect(log.warnings).toEqual([]);
  });

  it("tells the operator when the entry was refused, and names the version to report", async () => {
    const { deps, log } = harness(
      {},
      { recordProposal: () => Promise.reject(new Error("audit_chain_lock timeout")) },
    );
    expect(await createPolicyProposer(deps).propose(FORM)).toEqual({
      status: "unlogged",
      versionNumber: 7,
    });
    // One line, and not the error's text: the sink's message carries SQL and parameters.
    expect(log.warnings).toEqual([`${JSON.stringify({ audit_policy_proposed_failed: true })}\n`]);
  });

  it("does not undo the row: the version exists and the operator is told so", async () => {
    const { deps, log } = harness({}, { recordProposal: () => Promise.reject(new Error("x")) });
    const outcome = await createPolicyProposer(deps).propose(FORM);
    expect(log.proposals).toHaveLength(1);
    expect(outcome.status).toBe("unlogged");
  });
});

describe("the proposer itself", () => {
  it("answers unavailable instead of throwing, whatever a dependency does", async () => {
    const thrower = (): never => {
      throw new Error("boom");
    };
    const cases: readonly (readonly [string, ProposerDeps])[] = [
      ["check", harness({ check: thrower }).deps],
      ["parse", harness({ parseRequirement: thrower }).deps],
      ["register", harness({ openRegister: thrower }).deps],
      ["write", harness({}, { propose: () => Promise.reject(new Error("pg")) }).deps],
    ];
    for (const [label, deps] of cases) {
      expect(await createPolicyProposer(deps).propose(FORM), label).toEqual({
        status: "unavailable",
      });
    }
    // A session that cannot be read is not an operator, so it is refused rather than reported as
    // a broken builder. The message does not claim to know the role for that reason.
    const broken = harness({ readSession: () => Promise.reject(new Error("cookies")) }).deps;
    expect(await createPolicyProposer(broken).propose(FORM)).toEqual({ status: "forbidden" });
  });
});
