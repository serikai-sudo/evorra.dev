import { createEd25519SignerFromKeys, createEd25519VerifierFromKeys } from "@mcpshield/evidence";
import type { OperatorRoleName } from "@mcpshield/ui/components/role-chip";
import { generateKeyPairSync } from "node:crypto";
import { describe, expect, it } from "vitest";

import type { OptionalConfig } from "@/env";

import type { EvidenceKeys } from "./evidence-keys";
import {
  createGovernance,
  operatorAdmin,
  policyApprover,
  type GovernanceDeps,
  type GovernancePort,
} from "./governance";
import type { InviteResult } from "./operator-invite";
import type { ApproveResult } from "./policy-register";
import type { SessionState } from "./session";

/**
 * Who may approve, who may create an operator, and what each is told.
 *
 * Both actions are POST endpoints with no middleware in front of them, so the role check here is
 * the one that holds. Everything is exercised through injected ports: these tests say nothing
 * about Postgres and everything about the order in which the decisions are made — role, then
 * input, then configuration, then the write, then the trail.
 */

const PRESENT: OptionalConfig<string> = {
  kind: "present",
  value: "postgres://u:p@127.0.0.1:5432/db",
};

/**
 * A real pair, because the decision layer now verifies its own signature before the register is
 * touched: a stub signer whose bytes verify under nothing would make every approval refuse.
 */
const KEYS: EvidenceKeys = (() => {
  const pair = generateKeyPairSync("ed25519");
  const signer = createEd25519SignerFromKeys({
    privateKey: pair.privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
  });
  const verifier = createEd25519VerifierFromKeys({
    publicKey: pair.publicKey.export({ type: "spki", format: "pem" }).toString(),
  });
  if (!signer.ok || !verifier.ok) {
    throw new Error("keys");
  }
  return { ok: true, signer: signer.signer, verifier: verifier.verifier };
})();

function session(role: OperatorRoleName, sub = "dauren@bank.example"): () => Promise<SessionState> {
  return () =>
    Promise.resolve({
      kind: "signed_in",
      session: { sub, email: sub, roles: [role], role },
    });
}

type Calls = {
  approved: unknown[];
  recorded: unknown[];
  invited: unknown[];
  warnings: string[];
  /** Every port call in the order it happened, so "the row, then the trail" is checkable. */
  order: string[];
};

function port(
  calls: Calls,
  answers: {
    readonly approve?: ApproveResult;
    readonly invite?: InviteResult;
    readonly recordFails?: boolean;
  } = {},
): GovernancePort {
  return {
    approve: (input) => {
      calls.approved.push(input);
      calls.order.push("approve");
      if (answers.approve !== undefined) {
        return Promise.resolve(answers.approve);
      }
      // The seal is used the way the real writer uses it — asked for a signature over the row it
      // read, and a refusal becomes `seal_refused` with nothing written. A fake that ignored it
      // could not see whether the decision layer checks the signature it just produced.
      const sealed = input.seal({
        versionNumber: input.versionNumber,
        requirementText: "Credit officers may read the dossier of clients in their own branch.",
        irHash: "a".repeat(32),
        bundleDigest: "b".repeat(64),
        authorSub: "aigerim@bank.example",
        approverSub: input.approverSub,
        approvedAt: "2026-11-30T10:11:12.345Z",
      });
      return Promise.resolve(
        sealed.ok
          ? { ok: true, versionNumber: 7, irHash: "a".repeat(32) }
          : { ok: false, code: "seal_refused" },
      );
    },
    recordApproval: (input) => {
      calls.recorded.push(input);
      calls.order.push("record");
      return answers.recordFails === true
        ? Promise.reject(new Error("chain refused"))
        : Promise.resolve();
    },
    invite: (input) => {
      calls.invited.push(input);
      return Promise.resolve(
        answers.invite ?? {
          ok: true,
          sub: "new@bank.example",
          roles: ["reviewer"],
          temporaryPassword: "pw-16-characters",
          secretBase32: "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",
          uri: "otpauth://totp/evorra:new@bank.example?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",
        },
      );
    },
  };
}

function deps(
  calls: Calls,
  overrides: Partial<GovernanceDeps> = {},
  answers: Parameters<typeof port>[1] = {},
): GovernanceDeps {
  return {
    readSession: session("operator"),
    database: PRESENT,
    secrets: {
      kind: "present",
      value: {
        wrap: () => ({ ok: true, wrapped: new Uint8Array(45) }),
        unwrap: () => ({ ok: true, secretBase32: "GEZDGNBVGY3TQOJQ" }),
      },
    },
    keys: () => KEYS,
    openPort: () => port(calls, answers),
    warn: (line) => calls.warnings.push(line),
    ...overrides,
  };
}

function freshCalls(): Calls {
  return { approved: [], recorded: [], invited: [], warnings: [], order: [] };
}

describe("who may act", () => {
  it("lets an operator approve and an admin create, and nobody else", async () => {
    for (const [role, approve, invite] of [
      ["admin", true, true],
      ["operator", true, false],
      ["reviewer", false, false],
    ] as const) {
      expect(await policyApprover(session(role)), role).toEqual(
        approve ? expect.objectContaining({ role }) : undefined,
      );
      expect(await operatorAdmin(session(role)), role).toEqual(
        invite ? expect.objectContaining({ role }) : undefined,
      );
    }
  });

  it("treats a session that cannot be read as no role at all", async () => {
    const states: readonly (() => Promise<SessionState>)[] = [
      () => Promise.resolve({ kind: "unauthenticated" }),
      () => Promise.resolve({ kind: "misconfigured", code: "invalid_private_key" }),
      () => Promise.reject(new Error("cookie store exploded")),
    ];
    for (const read of states) {
      expect(await policyApprover(read)).toBeUndefined();
      expect(await operatorAdmin(read)).toBeUndefined();
    }
  });
});

describe("approving", () => {
  it("writes the row, then the trail, and reports both done", async () => {
    const calls = freshCalls();
    const outcome = await createGovernance(deps(calls)).approve(7);

    expect(outcome).toEqual({ status: "approved", versionNumber: 7 });
    // The row, then the trail. An entry naming an approval the register refused would be a false
    // record, while an approval with no entry is a gap somebody can see and report.
    expect(calls.order).toEqual(["approve", "record"]);
    expect(calls.approved).toEqual([
      expect.objectContaining({ versionNumber: 7, approverSub: "dauren@bank.example" }),
    ]);
    // The entry names the version the register answered with, not the one the caller asked for.
    expect(calls.recorded).toEqual([
      { operatorSub: "dauren@bank.example", versionNumber: 7, irHash: "a".repeat(32) },
    ]);
    expect(calls.warnings).toEqual([]);
  });

  it("says so out loud when the register changed and the chain did not", async () => {
    const calls = freshCalls();
    const outcome = await createGovernance(deps(calls, {}, { recordFails: true })).approve(7);

    // The approval is real and final; the trail is missing it. Swallowing that would be the one
    // failure the trail exists to prevent.
    expect(outcome).toEqual({ status: "unlogged", versionNumber: 7 });
    expect(calls.warnings).toEqual(['{"audit_policy_approved_failed":true}\n']);
    expect(calls.warnings.join("")).not.toContain("chain refused");
  });

  it("refuses a reviewer before it looks at anything else", async () => {
    const calls = freshCalls();
    const outcome = await createGovernance(
      deps(calls, { readSession: session("reviewer"), database: { kind: "absent" } }),
    ).approve(7);

    // `forbidden`, not `unavailable`: a reviewer must not learn from this screen whether the
    // register is even configured.
    expect(outcome).toEqual({ status: "forbidden" });
    expect(calls.approved).toEqual([]);
  });

  it("refuses a version number the register could not use", async () => {
    const calls = freshCalls();
    const governance = createGovernance(deps(calls));
    for (const bad of [undefined, null, "7", 0.5, Number.NaN, Number.MAX_SAFE_INTEGER + 2, {}]) {
      expect(await governance.approve(bad), JSON.stringify(bad)).toEqual({ status: "invalid" });
    }
    expect(calls.approved).toEqual([]);
  });

  it("writes nothing when the signer and the verifier do not belong together", async () => {
    // How a pair comes apart in practice: one side rotated, or one side mistyped. The signature
    // would be perfectly good Ed25519 and unreadable to this deployment, and because the register
    // makes an approval final that row could never be corrected — it would simply stop being
    // attestable, and domain 20 would read `not_enforced` on a policy two people did approve.
    const mine = generateKeyPairSync("ed25519");
    const theirs = generateKeyPairSync("ed25519");
    const signer = createEd25519SignerFromKeys({
      privateKey: mine.privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
    });
    const verifier = createEd25519VerifierFromKeys({
      publicKey: theirs.publicKey.export({ type: "spki", format: "pem" }).toString(),
    });
    if (!signer.ok || !verifier.ok) {
      throw new Error("keys");
    }
    const mismatched: EvidenceKeys = {
      ok: true,
      signer: signer.signer,
      verifier: verifier.verifier,
    };

    const calls = freshCalls();
    expect(await createGovernance(deps(calls, { keys: () => mismatched })).approve(7)).toEqual({
      status: "unsigned",
    });
    expect(calls.approved).toHaveLength(1);
    // The writer asked for a signature and was refused one, so it wrote nothing. A matching pair
    // on the same input is accepted, which is what makes this a check and not a blanket refusal.
    expect(calls.order).toEqual(["approve"]);
  });

  it("writes nothing without a database or a key, and names which is missing", async () => {
    for (const [overrides, expected] of [
      [{ database: { kind: "absent" } as OptionalConfig<string> }, "unavailable"],
      [{ database: { kind: "invalid" } as OptionalConfig<string> }, "unavailable"],
      [{ keys: (): EvidenceKeys => ({ ok: false, code: "missing_private_key" }) }, "unsigned"],
      [{ keys: (): EvidenceKeys => ({ ok: false, code: "invalid_private_key" }) }, "unsigned"],
    ] as const) {
      const calls = freshCalls();
      expect(
        await createGovernance(deps(calls, overrides)).approve(7),
        JSON.stringify(expected),
      ).toEqual({ status: expected });
      expect(calls.approved).toEqual([]);
    }
  });

  it("passes every refusal of the register through as its own answer", async () => {
    for (const [code, status] of [
      ["invalid_input", "invalid"],
      ["not_found", "not_found"],
      ["already_approved", "already_approved"],
      ["self_approval", "self_approval"],
      ["approver_inactive", "inactive"],
      ["seal_refused", "unsigned"],
      ["rejected", "rejected"],
      ["unavailable", "unconfirmed"],
    ] as const) {
      const calls = freshCalls();
      const outcome = await createGovernance(
        deps(calls, {}, { approve: { ok: false, code } }),
      ).approve(7);
      expect(outcome, code).toEqual({ status });
      // Nothing is recorded for an approval that did not happen.
      expect(calls.recorded, code).toEqual([]);
    }
  });

  it("never throws, whatever the port does", async () => {
    const calls = freshCalls();
    const exploding: GovernancePort = {
      approve: () => {
        throw new Error("boom");
      },
      recordApproval: () => Promise.resolve(),
      invite: () => {
        throw new Error("boom");
      },
    };
    expect(await createGovernance(deps(calls, { openPort: () => exploding })).approve(7)).toEqual({
      status: "unavailable",
    });
    expect(
      await createGovernance(
        deps(calls, { readSession: session("admin"), openPort: () => exploding }),
      ).invite({ email: "a@bank.example", roles: ["reviewer"] }),
    ).toEqual({ status: "unavailable" });
  });

  it("carries no address, key or SQL into the answer", async () => {
    const calls = freshCalls();
    const outcome = await createGovernance(
      deps(calls, {}, { approve: { ok: false, code: "rejected" } }),
    ).approve(7);
    const serialised = JSON.stringify(outcome);
    for (const literal of ["bank.example", "9f", "policy_versions"]) {
      expect(serialised, literal).not.toContain(literal);
    }
  });
});

describe("inviting", () => {
  it("creates the account and hands back both secrets once", async () => {
    const calls = freshCalls();
    const outcome = await createGovernance(deps(calls, { readSession: session("admin") })).invite({
      email: "new@bank.example",
      roles: ["reviewer"],
    });

    expect(outcome).toEqual({
      status: "created",
      sub: "new@bank.example",
      roles: ["reviewer"],
      temporaryPassword: "pw-16-characters",
      secretBase32: "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",
      uri: "otpauth://totp/evorra:new@bank.example?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",
    });
    // The acting admin travels with the request: the writer checks the register still lists them
    // as active, which a fifteen-minute session cannot.
    expect(calls.invited).toEqual([
      { email: "new@bank.example", roles: ["reviewer"], actorSub: "dauren@bank.example" },
    ]);
    // No audit entry, because no event type exists for creating an account. The screen says so.
    expect(calls.recorded).toEqual([]);
  });

  it("refuses an operator who is not an admin", async () => {
    const calls = freshCalls();
    for (const role of ["operator", "reviewer"] as const) {
      expect(
        await createGovernance(deps(calls, { readSession: session(role) })).invite({
          email: "new@bank.example",
          roles: ["reviewer"],
        }),
        role,
      ).toEqual({ status: "forbidden" });
    }
    expect(calls.invited).toEqual([]);
  });

  it("refuses a form that did not submit strings", async () => {
    const calls = freshCalls();
    const governance = createGovernance(deps(calls, { readSession: session("admin") }));
    for (const input of [
      { email: null, roles: ["reviewer"] },
      { email: 7, roles: ["reviewer"] },
      { email: "a@bank.example", roles: [7] },
      { email: "a@bank.example", roles: [null] },
    ]) {
      expect(await governance.invite(input), JSON.stringify(input)).toEqual({ status: "invalid" });
    }
    expect(calls.invited).toEqual([]);
  });

  it("creates nobody when this deployment cannot seal a seed", async () => {
    // An account with one factor is not an account, so the absence of the operator key is the end
    // of it rather than something to work around.
    const calls = freshCalls();
    expect(
      await createGovernance(
        deps(calls, { readSession: session("admin"), secrets: { kind: "absent" } }),
      ).invite({ email: "a@bank.example", roles: ["reviewer"] }),
    ).toEqual({ status: "unavailable" });
    expect(calls.invited).toEqual([]);
  });

  it("passes every refusal of the writer through as its own answer", async () => {
    for (const [code, status] of [
      ["invalid_input", "invalid"],
      ["role_not_grantable", "role_not_grantable"],
      ["actor_inactive", "inactive"],
      ["taken", "taken"],
      ["secret_failed", "unavailable"],
      ["unconfirmed", "unconfirmed"],
      ["rejected", "rejected"],
      ["unavailable", "unavailable"],
    ] as const) {
      const calls = freshCalls();
      expect(
        await createGovernance(
          deps(calls, { readSession: session("admin") }, { invite: { ok: false, code } }),
        ).invite({ email: "a@bank.example", roles: ["reviewer"] }),
        code,
      ).toEqual({ status });
    }
  });
});
