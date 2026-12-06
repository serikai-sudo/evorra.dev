import { recordOperatorAction, createOperatorAuditWriter } from "@mcpshield/audit";

import type { OptionalConfig } from "@/env";

import { sharedDatabase } from "./backend";
import { getSampleChecker, parseRequirement, type CheckState, type PolicyChecker } from "./compile";
import { SAMPLE_REQUIREMENT } from "./fixtures";
import { proposePolicyVersion, type ProposeInput, type ProposeResult } from "./policy-register";
import { hasRole, type OperatorSession, type SessionState } from "./session";

/**
 * The decision behind "Propose this policy", separated from the Server Action that wires it.
 *
 * The action itself can only be exercised through a request, because it reads cookies and ends in
 * a redirect that throws. Everything worth testing is here: who may propose, what is re-checked
 * before anything is written, in which order the two writes happen, and what the operator is told
 * when the second one fails.
 */

/** Lock, statement and append timeout of the audit write, ms. */
const AUDIT_TIMEOUT_MS = 5_000;

/**
 * What happened. `recorded` is the one the browser never sees: the action redirects on it, so
 * `ProposeState` is this union without it plus the state before the first press.
 */
export type ProposeOutcome =
  /** The version is in the register and the audit chain holds its entry. */
  | { readonly status: "recorded"; readonly versionNumber: number }
  /**
   * The version is in the register and the audit chain did not take the entry. Said out loud
   * rather than swallowed: a change to the register that left no trail is exactly what the trail
   * exists to prevent, and the operator is the one who can report it.
   */
  | { readonly status: "unlogged"; readonly versionNumber: number }
  /** The role may read policies but not change them. */
  | { readonly status: "forbidden" }
  /** The fresh check did not pass, or produced no addresses to record. */
  | { readonly status: "not_ready" }
  | { readonly status: "busy" }
  | { readonly status: "invalid" }
  /** The register refused the row, which includes an author it does not know as an operator. */
  | { readonly status: "rejected" }
  /**
   * The write did not come back with an answer, so whether the row is there is not known. A
   * connection lost at COMMIT is the case: the register may hold the version and may not. The
   * operator is told to look rather than told a number, because pressing again on the assumption
   * that nothing happened is how a register ends up with the same rule twice.
   */
  | { readonly status: "unconfirmed" }
  /** Nothing was attempted, so nothing was recorded. */
  | { readonly status: "unavailable" };

/**
 * The operator who may change the policy register, or nobody. Fail closed.
 *
 * One definition, used by both actions of this screen. A Server Action is a POST endpoint and this
 * build of Next has no middleware in front of one, so the layout's redirect and the page's
 * `notFound()` protect the render of the screen and not a request sent straight to an action with
 * its id, which is in the client bundle of a screen any signed in operator can load.
 *
 * Returns the session rather than a boolean, so the caller that writes the row takes the author
 * from the same read that allowed it and cannot read the cookie twice and get two answers.
 *
 * A reader that throws is a session that could not be established, which is not a role.
 */
export async function policyAuthor(
  readSession: () => Promise<SessionState>,
): Promise<OperatorSession | undefined> {
  try {
    const state = await readSession();
    return state.kind === "signed_in" && hasRole(state.session, "operator")
      ? state.session
      : undefined;
  } catch {
    return undefined;
  }
}

/** The two writes of a proposal. One port, because they go to one database. */
export type PolicyRegisterPort = {
  readonly propose: (input: ProposeInput) => Promise<ProposeResult>;
  /** Appends `policy_proposed` to the shared chain. Rejects when the chain refuses it. */
  readonly recordProposal: (input: {
    readonly operatorSub: string;
    readonly versionNumber: number;
    readonly irHash: string;
  }) => Promise<void>;
};

export function postgresPolicyRegister(
  databaseUrl: string,
  workspaceId: string,
): PolicyRegisterPort {
  const db = sharedDatabase(databaseUrl, workspaceId);
  return {
    propose: (input) => proposePolicyVersion(db, input),
    recordProposal: async (input) => {
      // The same appender, the same `audit_chain_lock` and the same chain as an agent's calls, so
      // one verification and one set of checkpoints covers both in the order they happened.
      const writer = createOperatorAuditWriter({ db, timeoutMs: AUDIT_TIMEOUT_MS });
      await recordOperatorAction(writer, {
        kind: "policy_proposed",
        operatorSub: input.operatorSub,
        outcome: "success",
        versionNumber: input.versionNumber,
        irHash: input.irHash,
      });
    },
  };
}

export type ProposerDeps = {
  readonly readSession: () => Promise<SessionState>;
  readonly database: OptionalConfig<string>;
  /** The real compile-and-attack run. Never the result the browser reported. */
  readonly check: (formData: FormData) => Promise<CheckState>;
  readonly parseRequirement: (formData: FormData) => string | undefined;
  readonly openRegister?: (databaseUrl: string, workspaceId: string) => PolicyRegisterPort;
  /** One JSON line when the audit chain refused the entry; the error text is not in it. */
  readonly warn?: (line: string) => void;
};

export type PolicyProposer = {
  propose(formData: FormData): Promise<ProposeOutcome>;
};

export function createPolicyProposer(deps: ProposerDeps): PolicyProposer {
  const warn = deps.warn ?? ((line: string): void => void process.stderr.write(line));

  const decide = async (formData: FormData): Promise<ProposeOutcome> => {
    // Role first. A reviewer must not learn from this screen whether their rule compiles, how
    // long a run takes or whether the register is reachable.
    const author = await policyAuthor(deps.readSession);
    if (author === undefined) {
      return { status: "forbidden" };
    }
    const requirementText = deps.parseRequirement(formData);
    if (requirementText === undefined) {
      return { status: "invalid" };
    }
    if (deps.database.kind !== "present") {
      return { status: "unavailable" };
    }

    // Compiled and attacked again here. A verdict rendered in a browser is not evidence, and
    // the addresses that go into the register come from this run rather than from that one.
    const checked = await deps.check(formData);
    // A builder that could not run is not a rule that failed its checks, and saying so would send
    // the operator to rewrite a rule that may be perfectly good.
    if (
      checked.status === "busy" ||
      checked.status === "invalid" ||
      checked.status === "unavailable"
    ) {
      return { status: checked.status };
    }
    if (checked.status !== "checked" || !checked.gate.passed || checked.artifacts === undefined) {
      return { status: "not_ready" };
    }
    const artifacts = checked.artifacts;

    const register = (deps.openRegister ?? postgresPolicyRegister)(
      deps.database.value,
      author.workspaceId,
    );
    const written = await register.propose({
      requirementText,
      irHash: artifacts.irHash,
      bundleDigest: artifacts.bundleDigest,
      authorSub: author.sub,
      ...(artifacts.policyIr ? { policyIr: artifacts.policyIr } : {}),
    });
    if (!written.ok) {
      switch (written.code) {
        case "rejected":
          // An integrity violation aborts the transaction, so there is certainly no row.
          return { status: "rejected" };
        case "invalid_input":
        case "exhausted":
          // Refused before the insert, so there is certainly no row either.
          return { status: "unavailable" };
        case "unavailable":
          return { status: "unconfirmed" };
      }
    }

    // After the row, never before. An entry naming a version that does not exist would be a
    // false record, while a version with no entry is inert until somebody approves it.
    try {
      await register.recordProposal({
        operatorSub: author.sub,
        versionNumber: written.versionNumber,
        irHash: artifacts.irHash,
      });
    } catch {
      warn(`${JSON.stringify({ audit_policy_proposed_failed: true })}\n`);
      return { status: "unlogged", versionNumber: written.versionNumber };
    }
    return { status: "recorded", versionNumber: written.versionNumber };
  };

  return {
    // Fail closed rather than throw. A Server Action that rejects gives the composer a generic
    // error and no state, so a dependency that breaks would look the same as a rule that was
    // refused. `unavailable` says what is true in every one of those cases: nothing was recorded
    // as far as this press can tell, and the register is where to look.
    propose: async (formData) => {
      try {
        return await decide(formData);
      } catch {
        return { status: "unavailable" };
      }
    },
  };
}

export type SampleProposerDeps = Omit<ProposerDeps, "check" | "parseRequirement"> & {
  /** Defaults to the no-model checker. Injected so a test does not pay for the corpus. */
  readonly checker?: PolicyChecker;
};

/**
 * Proposes the built-in sample policy, with no model and no text from the caller.
 *
 * Why it exists: every pending version so far had to come from a rule somebody typed into the
 * composer, and a deployment that connects no language model therefore had nothing to approve —
 * four eyes could not be shown at all. The rule here is a build-time constant, so the proposal is
 * a constant too, and the same requirement always yields the same two addresses.
 *
 * It is not a second way into the register. The form is built here and then handed to the very
 * same `createPolicyProposer`: one role gate (`policyAuthor`, operator or above), one re-check
 * before anything is written, one row, one `policy_proposed` entry, one set of outcomes. The only
 * difference is where the text comes from and which checker compiles it, and the checker is the
 * one that cannot reach a model (`getSampleChecker`).
 *
 * The corpus still runs. `createPolicyProposer` writes nothing unless the gate passed, and
 * handing it a verdict nobody produced is exactly what that precondition is there to prevent: a
 * regression in the sample policy or in the gate has to block this button, not be recorded by it.
 */
export async function proposeSamplePolicy(deps: SampleProposerDeps): Promise<ProposeOutcome> {
  const checker = deps.checker ?? getSampleChecker();
  const form = new FormData();
  form.set("requirement", SAMPLE_REQUIREMENT);
  // The real `parseRequirement`, over a form this function filled: the text the register stores is
  // the text the compiler was given, normalised by the one function that normalises it.
  return createPolicyProposer({
    ...deps,
    check: (formData) => checker.check(formData),
    parseRequirement,
  }).propose(form);
}
