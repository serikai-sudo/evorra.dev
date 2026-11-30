import { createOperatorAuditWriter, recordOperatorAction } from "@mcpshield/audit";
import {
  sealPolicyVersion,
  verifyPolicyVersion,
  type PolicyVersionInput,
  type PolicyVersionSealResult,
} from "@mcpshield/evidence";
import type { OperatorSecretsPort } from "@mcpshield/identity";

import type { OptionalConfig } from "@/env";

import { sharedDatabase } from "./backend";
import { getEvidenceKeys, type EvidenceKeys } from "./evidence-keys";
import {
  inviteOperator,
  type InvitableRole,
  type InviteDeps,
  type InviteInput,
  type InviteResult,
} from "./operator-invite";
import { approvePolicyVersion, type ApproveInput, type ApproveResult } from "./policy-register";
import { hasRole, type OperatorSession, type SessionState } from "./session";

/**
 * The two decisions of the governance screen, separated from the Server Actions that wire them.
 *
 * The actions themselves can only be exercised through a request: they read cookies and revalidate
 * a path. Everything worth testing is here — who may act, what is checked before anything is
 * written, in which order the two writes of an approval happen, and what the operator is told when
 * the second one fails.
 */

/** Lock, statement and append timeout of the audit write, ms. */
const AUDIT_TIMEOUT_MS = 5_000;

export type ApproveOutcome =
  /** Signed, recorded in the register and recorded in the chain. */
  | { readonly status: "approved"; readonly versionNumber: number }
  /**
   * Signed and in the register, and the chain did not take the entry. Said out loud rather than
   * swallowed: an approval that left no trail is the one thing the trail exists to prevent, and
   * the operator is the one who can report it.
   */
  | { readonly status: "unlogged"; readonly versionNumber: number }
  /** The role may read the register but not approve. */
  | { readonly status: "forbidden" }
  | { readonly status: "invalid" }
  | { readonly status: "not_found" }
  | { readonly status: "already_approved" }
  /** Four eyes means two people, and this press came from the author. */
  | { readonly status: "self_approval" }
  /** The register no longer knows this operator as active, whatever their session still says. */
  | { readonly status: "inactive" }
  /** No usable evidence key, so nothing could be signed and nothing was written. */
  | { readonly status: "unsigned" }
  | { readonly status: "rejected" }
  /**
   * The write did not come back with an answer, so whether the row is approved is not known. The
   * operator is told to look rather than told it worked: the approval is final once it lands, so
   * pressing again on the assumption that nothing happened is answered by the register itself.
   */
  | { readonly status: "unconfirmed" }
  | { readonly status: "unavailable" };

export type InviteOutcome =
  /** The one time these two secrets exist in a readable form. */
  | {
      readonly status: "created";
      readonly sub: string;
      readonly roles: readonly InvitableRole[];
      readonly temporaryPassword: string;
      readonly secretBase32: string;
      readonly uri: string;
    }
  /** Only an admin may create an account. */
  | { readonly status: "forbidden" }
  | { readonly status: "invalid" }
  /** A role the console does not grant was asked for: it creates readers only. */
  | { readonly status: "role_not_grantable" }
  /** The register no longer knows this admin as active, whatever their session still says. */
  | { readonly status: "inactive" }
  | { readonly status: "taken" }
  | { readonly status: "rejected" }
  /** The write did not answer, so whether the account exists is not known. */
  | { readonly status: "unconfirmed" }
  | { readonly status: "unavailable" };

/**
 * Signs an approval and checks its own signature before anybody writes it.
 *
 * The same rule the checkpoint writer keeps, and for the same reason: a signer paired with a
 * verifier that does not match it would otherwise produce an approval this deployment can never
 * read back. The register makes an approval final, so that row could not be corrected or
 * re-approved — it would simply stop being attestable, and domain 20 would quietly read
 * `not_enforced` on a policy two people really did approve.
 *
 * A key rotated on one side, or mistyped, is exactly how a pair comes apart. Refusing here means
 * the screen says this deployment has no usable key, and nothing is written.
 */
function sealVerified(
  input: PolicyVersionInput,
  keys: Extract<EvidenceKeys, { readonly ok: true }>,
): PolicyVersionSealResult {
  const sealed = sealPolicyVersion(input, { signer: keys.signer });
  if (!sealed.ok) {
    return sealed;
  }
  return verifyPolicyVersion(sealed.signed, { verifier: keys.verifier }).valid
    ? sealed
    : { ok: false, code: "signing_failed" };
}

/**
 * The operator who may approve, or nobody. Fail closed.
 *
 * `operator` and above, the same bar as proposing: four eyes is about two different people, not
 * about a higher rank. A Server Action is a POST endpoint with no middleware in front of it in
 * this build of Next, so this is the check that matters, not the page's own.
 *
 * Returns the session rather than a boolean, so the approver's address comes from the same read
 * that allowed the press.
 */
export async function policyApprover(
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

/** The admin who may create an operator, or nobody. Fail closed. */
export async function operatorAdmin(
  readSession: () => Promise<SessionState>,
): Promise<OperatorSession | undefined> {
  try {
    const state = await readSession();
    return state.kind === "signed_in" && hasRole(state.session, "admin")
      ? state.session
      : undefined;
  } catch {
    return undefined;
  }
}

/** The two writes of an approval, and the one write of an invite. One port, one database. */
export type GovernancePort = {
  readonly approve: (input: ApproveInput) => Promise<ApproveResult>;
  /** Appends `policy_approved` to the shared chain. Rejects when the chain refuses it. */
  readonly recordApproval: (input: {
    readonly operatorSub: string;
    readonly versionNumber: number;
    readonly irHash: string;
  }) => Promise<void>;
  readonly invite: (input: InviteInput, deps: InviteDeps) => Promise<InviteResult>;
};

export function postgresGovernance(databaseUrl: string): GovernancePort {
  const db = sharedDatabase(databaseUrl);
  return {
    approve: (input) => approvePolicyVersion(db, input),
    recordApproval: async (input) => {
      // The same appender, the same `audit_chain_lock` and the same chain as an agent's calls, so
      // one verification and one set of checkpoints covers both in the order they happened.
      const writer = createOperatorAuditWriter({ db, timeoutMs: AUDIT_TIMEOUT_MS });
      await recordOperatorAction(writer, {
        kind: "policy_approved",
        operatorSub: input.operatorSub,
        outcome: "success",
        versionNumber: input.versionNumber,
        irHash: input.irHash,
      });
    },
    invite: (input, inviteDeps) => inviteOperator(db, input, inviteDeps),
  };
}

export type GovernanceDeps = {
  readonly readSession: () => Promise<SessionState>;
  readonly database: OptionalConfig<string>;
  /** The operator contour's secrets port, which seals a new account's TOTP seed to its address. */
  readonly secrets: OptionalSecrets;
  /** The evidence key pair that signs an approval. */
  readonly keys?: () => EvidenceKeys;
  readonly openPort?: (databaseUrl: string) => GovernancePort;
  readonly now?: () => number;
  /** One JSON line when the audit chain refused the entry; the error text is not in it. */
  readonly warn?: (line: string) => void;
};

/** Present only when the operator contour is configured; absent means nobody can be created. */
export type OptionalSecrets =
  { readonly kind: "present"; readonly value: OperatorSecretsPort } | { readonly kind: "absent" };

export type InviteRequest = {
  readonly email: unknown;
  readonly roles: readonly unknown[];
};

export type Governance = {
  approve(versionNumber: unknown): Promise<ApproveOutcome>;
  invite(input: InviteRequest): Promise<InviteOutcome>;
};

export function createGovernance(deps: GovernanceDeps): Governance {
  const warn = deps.warn ?? ((line: string): void => void process.stderr.write(line));
  const readKeys = deps.keys ?? getEvidenceKeys;

  const decideApprove = async (versionNumber: unknown): Promise<ApproveOutcome> => {
    // Role first. Nothing below it learns whether the register is reachable or whether a key
    // exists on this deployment.
    const approver = await policyApprover(deps.readSession);
    if (approver === undefined) {
      return { status: "forbidden" };
    }
    if (typeof versionNumber !== "number" || !Number.isSafeInteger(versionNumber)) {
      return { status: "invalid" };
    }
    if (deps.database.kind !== "present") {
      return { status: "unavailable" };
    }
    const keys = readKeys();
    if (!keys.ok) {
      // An unsigned approval is not a weaker approval, it is a row the schema refuses. Saying
      // "unsigned" rather than "unavailable" sends an admin to the key and not to the database.
      return { status: "unsigned" };
    }

    const port = (deps.openPort ?? postgresGovernance)(deps.database.value);
    const written = await port.approve({
      versionNumber,
      approverSub: approver.sub,
      seal: (input) => sealVerified(input, keys),
      ...(deps.now === undefined ? {} : { now: deps.now }),
    });
    if (!written.ok) {
      switch (written.code) {
        case "invalid_input":
          return { status: "invalid" };
        case "not_found":
          return { status: "not_found" };
        case "already_approved":
          return { status: "already_approved" };
        case "self_approval":
          return { status: "self_approval" };
        case "approver_inactive":
          return { status: "inactive" };
        case "seal_refused":
          return { status: "unsigned" };
        case "rejected":
          // An integrity violation aborts the statement, so the row is certainly not approved.
          return { status: "rejected" };
        case "unavailable":
          return { status: "unconfirmed" };
      }
    }

    // After the row, never before. An entry claiming an approval that is not in the register
    // would be a false record, while an approved version with no entry is a gap an operator can
    // see and report.
    try {
      await port.recordApproval({
        operatorSub: approver.sub,
        versionNumber: written.versionNumber,
        irHash: written.irHash,
      });
    } catch {
      warn(`${JSON.stringify({ audit_policy_approved_failed: true })}\n`);
      return { status: "unlogged", versionNumber: written.versionNumber };
    }
    return { status: "approved", versionNumber: written.versionNumber };
  };

  const decideInvite = async (input: InviteRequest): Promise<InviteOutcome> => {
    const admin = await operatorAdmin(deps.readSession);
    if (admin === undefined) {
      return { status: "forbidden" };
    }
    if (typeof input.email !== "string") {
      return { status: "invalid" };
    }
    const roles = input.roles.filter((role): role is string => typeof role === "string");
    if (roles.length !== input.roles.length) {
      return { status: "invalid" };
    }
    if (deps.database.kind !== "present") {
      return { status: "unavailable" };
    }
    if (deps.secrets.kind !== "present") {
      // No sealing key means no second factor, and an account with one factor is not an account.
      return { status: "unavailable" };
    }

    const port = (deps.openPort ?? postgresGovernance)(deps.database.value);
    const created = await port.invite(
      { email: input.email, roles, actorSub: admin.sub },
      { secrets: deps.secrets.value },
    );
    if (!created.ok) {
      switch (created.code) {
        case "invalid_input":
          return { status: "invalid" };
        case "role_not_grantable":
          return { status: "role_not_grantable" };
        case "actor_inactive":
          return { status: "inactive" };
        case "taken":
          return { status: "taken" };
        case "secret_failed":
        case "unavailable":
          return { status: "unavailable" };
        case "unconfirmed":
          return { status: "unconfirmed" };
        case "rejected":
          return { status: "rejected" };
      }
    }
    return {
      status: "created",
      sub: created.sub,
      roles: created.roles,
      temporaryPassword: created.temporaryPassword,
      secretBase32: created.secretBase32,
      uri: created.uri,
    };
  };

  return {
    // Fail closed rather than throw. An action that rejects gives the screen a generic error and
    // no state, so a broken dependency would look like a refused press. `unavailable` and
    // `unconfirmed` say what is true: as far as this press can tell, go and look at the register.
    approve: async (versionNumber) => {
      try {
        return await decideApprove(versionNumber);
      } catch {
        return { status: "unavailable" };
      }
    },
    invite: async (input) => {
      try {
        return await decideInvite(input);
      } catch {
        return { status: "unavailable" };
      }
    },
  };
}
