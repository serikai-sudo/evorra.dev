import { generateKeyPairSync } from "node:crypto";
import { existsSync } from "node:fs";
import { fileURLToPath } from "node:url";

import { verifyAuditChain } from "@mcpshield/audit";
import {
  auditEvents,
  createDatabase,
  operatorAccounts,
  policyVersions,
  readDatabaseEnv,
  type Database,
} from "@mcpshield/db";
import {
  createEd25519SignerFromKeys,
  createEd25519VerifierFromKeys,
  verifyPolicyVersion,
  type Signer,
  type Verifier,
} from "@mcpshield/evidence";
import { asc, eq, sql } from "drizzle-orm";
import { migrate } from "drizzle-orm/node-postgres/migrator";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

import { canonicalDigest, cedarLowering, contentId, liftToIR } from "@mcpshield/security-ir";

import { compilerContext, SAMPLE_PROPOSAL } from "./compile";
import { SAMPLE_REQUIREMENT, VOCABULARY } from "./fixtures";
import { createGovernance, postgresGovernance } from "./governance";
import {
  approvePolicyVersion,
  proposePolicyVersion,
  readSignedPolicyVersion,
} from "./policy-register";
import { postgresPolicyRegister, proposeSamplePolicy } from "./propose";
import type { SessionState } from "./session";

/**
 * Governance against a real register, on a throwaway database migrated with the real migrations.
 * Outside the gate, like every test here that needs Postgres:
 *
 *   pnpm --filter @mcpshield/control-plane test:integration
 *
 * What only a real database can show: that the approval satisfies every CHECK of
 * `policy_versions`, that the trigger makes an approval final, that four eyes is refused by the
 * schema and not only by the screen, and that one chain holds the proposal and the approval in
 * the order they happened.
 *
 * Creating an account is no longer here. It is an invitation the admin cannot read back and a
 * claim the invitee makes themselves, so it is covered end to end against a real register in
 * `./invite-claim.integration.test.ts`.
 */

const ROOT_ENV_FILE = fileURLToPath(new URL("../../../../.env", import.meta.url));
const MIGRATIONS = fileURLToPath(new URL("../../../../packages/db/migrations", import.meta.url));

const AUTHOR = "aigerim@bank.example";
const APPROVER = "dauren@bank.example";
/** A third operator, so two of them can race to approve one proposal. */
const SECOND_APPROVER = "madina@bank.example";
const REQUIREMENT = "Credit officers may read the dossier of clients in their own branch.";
const IR_HASH = "a".repeat(32);
const BUNDLE = "b".repeat(64);

function serverUrl(): string {
  if (existsSync(ROOT_ENV_FILE)) {
    process.loadEnvFile(ROOT_ENV_FILE);
  }
  return readDatabaseEnv(process.env).DATABASE_URL;
}

async function asAdmin(statement: string): Promise<void> {
  const admin = createDatabase(serverUrl());
  try {
    await admin.db.execute(sql.raw(statement));
  } finally {
    await admin.close();
  }
}

let url: string | undefined;
let name: string | undefined;
let db: Database | undefined;
let close: (() => Promise<void>) | undefined;
let platform: Database;
let signer: Signer;
let verifier: Verifier;

beforeAll(async () => {
  name = `cp_governance_${String(process.pid)}`;
  await asAdmin(`DROP DATABASE IF EXISTS "${name}" WITH (FORCE)`);
  await asAdmin(`CREATE DATABASE "${name}"`);
  const target = new URL(serverUrl());
  target.pathname = `/${name}`;
  url = target.toString();

  const handle = createDatabase(url);
  db = handle.forWorkspace("test-workspace");
  close = handle.close;
  platform = handle.db;
  await migrate(handle.db, {
    migrationsFolder: MIGRATIONS,
    migrationsSchema: "drizzle",
    migrationsTable: "__drizzle_migrations",
  });
  await handle.db.execute(
    sql`insert into workspaces (id, name) values ('test-workspace', 'Test workspace')`,
  );
  // Both are foreign keys of the register, so neither the author nor the approver can be somebody
  // this deployment does not know as an operator.
  for (const sub of [AUTHOR, APPROVER, SECOND_APPROVER]) {
    await handle.db.insert(operatorAccounts).values({
      sub,
      email: sub,
      passwordHash: "scrypt$16384$8$1$c2FsdA$aGFzaA",
      totpSecret: new Uint8Array(60).fill(1),
      roles: ["operator"],
      active: true,
    });
  }

  await handle.db.execute(sql`insert into operator_memberships (workspace_id, sub, roles)
    select 'test-workspace', sub, roles from operator_accounts`);
  const pair = generateKeyPairSync("ed25519");
  const signerResult = createEd25519SignerFromKeys({
    privateKey: pair.privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
  });
  const verifierResult = createEd25519VerifierFromKeys({
    publicKey: pair.publicKey.export({ type: "spki", format: "pem" }).toString(),
  });
  if (!signerResult.ok || !verifierResult.ok) {
    throw new Error("keys");
  }
  signer = signerResult.signer;
  verifier = verifierResult.verifier;
}, 120_000);

afterAll(async () => {
  await close?.();
  if (name !== undefined) {
    await asAdmin(`DROP DATABASE IF EXISTS "${name}" WITH (FORCE)`);
  }
}, 60_000);

function database(): Database {
  if (db === undefined) {
    throw new Error("no database");
  }
  return db;
}

function session(sub: string, role: "reviewer" | "operator" | "admin" = "operator"): SessionState {
  return {
    kind: "signed_in",
    session: {
      workspaceId: "test-workspace",
      workspaceName: "Test workspace",
      sub,
      email: sub,
      roles: [role],
      role,
    },
  };
}

function governanceFor(sub: string, role: "reviewer" | "operator" | "admin" = "operator") {
  if (url === undefined) {
    throw new Error("no database");
  }
  const databaseUrl = url;
  return createGovernance({
    readSession: () => Promise.resolve(session(sub, role)),
    database: { kind: "present", value: databaseUrl },
    keys: () => ({ ok: true, signer, verifier }),
    openPort: () => postgresGovernance(databaseUrl, "test-workspace"),
  });
}

/** Proposes one pending version and answers its number. */
async function propose(text = REQUIREMENT, irHash = IR_HASH): Promise<number> {
  const written = await proposePolicyVersion(database(), {
    requirementText: text,
    irHash,
    bundleDigest: BUNDLE,
    authorSub: AUTHOR,
  });
  if (!written.ok) {
    throw new Error(written.code);
  }
  return written.versionNumber;
}

/**
 * Waits until some backend in this database is blocked on a lock.
 *
 * A definite state to wait for rather than a pause to hope through: the test proceeds only once
 * the press it started is provably waiting. Gives up rather than hanging, because a press that
 * never blocks is itself the finding.
 */
async function waitForBlockedBackend(): Promise<void> {
  for (let attempt = 0; attempt < 400; attempt += 1) {
    const result = await platform.execute(
      sql`select count(*)::int as waiting from pg_stat_activity
          where wait_event_type = 'Lock' and datname = current_database()`,
    );
    const waiting: unknown = Object.getOwnPropertyDescriptor(
      result.rows[0] ?? {},
      "waiting",
    )?.value;
    if (typeof waiting === "number" && waiting > 0) {
      return;
    }
    await new Promise((resolve) => setTimeout(resolve, 25));
  }
  throw new Error("nothing ever blocked on the row");
}

describe("the second pair of eyes, on a real register", () => {
  it("signs the version, stores four columns together, and the signature verifies", async () => {
    const versionNumber = await propose();
    const outcome = await governanceFor(APPROVER).approve(versionNumber);
    expect(outcome).toEqual({ status: "approved", versionNumber });

    const [row] = await database()
      .select()
      .from(policyVersions)
      .where(eq(policyVersions.versionNumber, BigInt(versionNumber)));
    expect(row?.approverSub).toBe(APPROVER);
    expect(row?.approvedAt).toBeInstanceOf(Date);
    expect(row?.signatureKeyId).toBe(signer.keyId);
    expect(row?.signatureValue?.byteLength).toBe(64);

    // The signature is over the record the register holds, so a regulator can rebuild it from the
    // row and check it without trusting the screen that wrote it.
    const signed = await readSignedPolicyVersion(database(), { irHash: IR_HASH, verifier });
    expect(signed?.record.versionNumber).toBe(versionNumber);
    expect(signed?.record.authorSub).toBe(AUTHOR);
    expect(signed?.record.approverSub).toBe(APPROVER);
    expect(signed?.record.approvedAt).toBe(row?.approvedAt?.toISOString());
    expect(verifyPolicyVersion(signed, { verifier })).toEqual({ valid: true, failures: [] });
    // And not under another deployment's key.
    const other = generateKeyPairSync("ed25519");
    const otherVerifier = createEd25519VerifierFromKeys({
      publicKey: other.publicKey.export({ type: "spki", format: "pem" }).toString(),
    });
    if (!otherVerifier.ok) {
      throw new Error("keys");
    }
    expect(verifyPolicyVersion(signed, { verifier: otherVerifier.verifier }).valid).toBe(false);
  });

  it("holds the proposal and the approval in one chain, in order", async () => {
    const versionNumber = await propose("Only payments staff may move money between accounts.");
    // The proposal's entry is written by the composer's port, here called directly so this case
    // does not need the compiler and the attack corpus to run.
    await postgresPolicyRegister(url ?? "", "test-workspace").recordProposal({
      operatorSub: AUTHOR,
      versionNumber,
      irHash: IR_HASH,
    });
    await governanceFor(APPROVER).approve(versionNumber);

    const rows = await database()
      .select({
        sequenceNumber: auditEvents.sequenceNumber,
        eventType: auditEvents.eventType,
        toolName: auditEvents.toolName,
        payload: auditEvents.payload,
      })
      .from(auditEvents)
      .orderBy(asc(auditEvents.sequenceNumber));

    const mine = rows.filter((row) => {
      const payload: unknown = row.payload;
      return (
        typeof payload === "object" &&
        payload !== null &&
        Object.getOwnPropertyDescriptor(payload, "versionNumber")?.value === versionNumber
      );
    });
    expect(mine.map((row) => row.eventType)).toEqual(["policy_proposed", "policy_approved"]);
    // An operator action names no tool, which the `audit_events_tool_name_presence` CHECK ties to
    // the event type: an agent row without one would not be accepted at all.
    expect(mine.map((row) => row.toolName)).toEqual([null, null]);
    expect(Object.getOwnPropertyDescriptor(mine[1]?.payload as object, "operatorSub")?.value).toBe(
      APPROVER,
    );

    // One verification covers both halves of the chain.
    expect(await verifyAuditChain({ db: database() })).toMatchObject({ valid: true });
  });

  it("refuses the author as their own approver, in the writer and in the schema", async () => {
    const versionNumber = await propose("Treasury may read the position of any desk.");
    expect(await governanceFor(AUTHOR).approve(versionNumber)).toEqual({
      status: "self_approval",
    });

    // And the database refuses it too, so the writer's check is a courtesy and not the defence.
    await expect(
      database()
        .update(policyVersions)
        .set({
          approverSub: AUTHOR,
          approvedAt: new Date(),
          signatureKeyId: "9f".repeat(16),
          signatureValue: new Uint8Array(64),
        })
        .where(eq(policyVersions.versionNumber, BigInt(versionNumber))),
    ).rejects.toThrow();
  });

  it("makes an approval final, which the trigger enforces", async () => {
    const versionNumber = await propose("Risk may read any dossier during an audit window.");
    expect(await governanceFor(APPROVER).approve(versionNumber)).toEqual({
      status: "approved",
      versionNumber,
    });
    // A second press is told the truth rather than being allowed to re-sign.
    expect(await governanceFor(APPROVER).approve(versionNumber)).toEqual({
      status: "already_approved",
    });
    // Even past this writer: the trigger raises `policy_versions approval is final`.
    await expect(
      database()
        .update(policyVersions)
        .set({
          approverSub: APPROVER,
          approvedAt: new Date(),
          signatureKeyId: "9f".repeat(16),
          signatureValue: new Uint8Array(64),
        })
        .where(eq(policyVersions.versionNumber, BigInt(versionNumber))),
    ).rejects.toThrow();
  });

  it("waits for an approval in flight and then reports it, rather than signing a second one", async () => {
    // The one case the row lock exists for, made deterministic: another operator's approval is
    // already in flight and uncommitted when this one is pressed.
    //
    // The blocker holds the row the way a half-finished approval does. The writer's read asks for
    // the row lock, so it waits there; once the blocker commits it reads the approval that landed
    // and says so. Without the lock the read would see the pre-blocker row, sign a second
    // approval, and only then block on its own update — which the trigger refuses as final, so an
    // operator would be told the register did not answer about a version that is approved.
    const versionNumber = await propose("Compliance may read any dossier flagged for review.");
    const blocker = createDatabase(url ?? "");
    let locked: () => void = () => undefined;
    let release: () => void = () => undefined;
    const isLocked = new Promise<void>((resolve) => {
      locked = resolve;
    });
    const held = new Promise<void>((resolve) => {
      release = resolve;
    });

    const blocking = blocker.db.transaction(async (tx) => {
      await tx
        .update(policyVersions)
        .set({
          approverSub: SECOND_APPROVER,
          approvedAt: new Date(),
          signatureKeyId: "9f".repeat(16),
          signatureValue: new Uint8Array(64),
        })
        .where(eq(policyVersions.versionNumber, BigInt(versionNumber)));
      locked();
      await held;
    });

    try {
      await isLocked;
      const pressed = governanceFor(APPROVER).approve(versionNumber);
      // Released only once this press is provably waiting on the row, so the order of the two is
      // a fact and not a hope. With the lock it waits at its read; without it, it waits at its
      // update, having already signed — which is the difference this case is about.
      await waitForBlockedBackend();
      release();
      await blocking;
      expect(await pressed).toEqual({ status: "already_approved" });
    } finally {
      release();
      await blocking.catch(() => undefined);
      await blocker.close();
    }

    // The approval on the row is the blocker's, and this press added nothing.
    const [settled] = await database()
      .select({ approverSub: policyVersions.approverSub })
      .from(policyVersions)
      .where(eq(policyVersions.versionNumber, BigInt(versionNumber)));
    expect(settled?.approverSub).toBe(SECOND_APPROVER);
  });

  it("lets two approvers press at the same moment and leaves one approval", async () => {
    const versionNumber = await propose("Treasury may read a position during settlement.");
    const [first, second] = await Promise.all([
      governanceFor(APPROVER).approve(versionNumber),
      governanceFor(SECOND_APPROVER).approve(versionNumber),
    ]);

    const statuses = [first.status, second.status].sort();
    expect(statuses).toEqual(["already_approved", "approved"]);

    // Exactly one approver is on the row, and it is the one that was told it succeeded.
    const [row] = await database()
      .select({ approverSub: policyVersions.approverSub })
      .from(policyVersions)
      .where(eq(policyVersions.versionNumber, BigInt(versionNumber)));
    const winner = first.status === "approved" ? APPROVER : SECOND_APPROVER;
    expect(row?.approverSub).toBe(winner);
  });

  it("answers no document for a row whose signature was tampered with", async () => {
    const irHash = "d".repeat(32);
    const versionNumber = await propose(
      "Audit may read the dossier of any closed account.",
      irHash,
    );
    expect(await governanceFor(APPROVER).approve(versionNumber)).toEqual({
      status: "approved",
      versionNumber,
    });
    expect(await readSignedPolicyVersion(database(), { irHash, verifier })).not.toBeUndefined();

    // Flipping one byte of a stored signature takes more than write access: the update trigger
    // raises `policy_versions approval is final` on any change to an approved row, so this has to
    // disable it the way only the table's owner can. That is the threat the signature is for.
    await expect(
      database().execute(
        sql`update policy_versions set signature_value = ${new Uint8Array(64)} where version_number = ${BigInt(versionNumber)}`,
      ),
    ).rejects.toThrow();

    await platform.execute(
      sql.raw("alter table policy_versions disable trigger policy_versions_approval_once"),
    );
    try {
      await platform.execute(
        sql`update policy_versions set signature_value = ${new Uint8Array(64)} where version_number = ${BigInt(versionNumber)}`,
      );
    } finally {
      await platform.execute(
        sql.raw("alter table policy_versions enable trigger policy_versions_approval_once"),
      );
    }

    // The reader verifies before it hands anything back, so the passport receives no document at
    // all rather than one whose signature it would have had to check for itself.
    expect(await readSignedPolicyVersion(database(), { irHash, verifier })).toBeUndefined();
  });

  it("refuses an approver the deployment does not know", async () => {
    const versionNumber = await propose("Support may read the status of a lead.");
    const result = await approvePolicyVersion(database(), {
      versionNumber,
      approverSub: "stranger@bank.example",
      seal: () => {
        throw new Error("unreachable: the foreign key refuses first");
      },
    });
    // The seal is never reached, because the row is read first and the approver is checked by the
    // foreign key when the update runs. Either way nothing is written.
    expect(result.ok).toBe(false);
  });

  it("answers no document for a policy nobody has approved", async () => {
    await propose(
      "Branch managers may read the dossier of a client they onboarded.",
      "c".repeat(32),
    );
    expect(
      await readSignedPolicyVersion(database(), { irHash: "c".repeat(32), verifier }),
    ).toBeUndefined();
    // And none for an address that is not an IR hash at all.
    for (const irHash of ["", "zz", `ir-${"a".repeat(32)}`, "A".repeat(32)]) {
      expect(
        await readSignedPolicyVersion(database(), { irHash, verifier }),
        irHash,
      ).toBeUndefined();
    }
  });
});

describe("the built-in sample policy, proposed with no model", () => {
  /** The addresses of the sample policy, derived here and not read from the code under test. */
  function sampleAddresses(): { readonly irHash: string; readonly bundleDigest: string } {
    const lifted = liftToIR(SAMPLE_PROPOSAL, compilerContext(VOCABULARY));
    if (!lifted.ok) {
      throw new Error(lifted.code);
    }
    const lowered = cedarLowering.lower(lifted.ir);
    if (!lowered.ok) {
      throw new Error("lowering failed");
    }
    return {
      irHash: contentId("ir", lifted.ir).slice("ir-".length),
      bundleDigest: canonicalDigest(lowered.output),
    };
  }

  /**
   * The whole point of the step, end to end on a real register: an operator records the policy
   * this build contains without a model being connected, a different operator signs it off, and
   * what comes out verifies as a four-eyes version. Before this, a deployment with no model had
   * nothing for a second pair of eyes to look at.
   */
  it("is recorded by one operator and signed off by another", async () => {
    const databaseUrl = url ?? "";
    const addresses = sampleAddresses();

    const recorded = await proposeSamplePolicy({
      readSession: () => Promise.resolve(session(AUTHOR)),
      database: { kind: "present", value: databaseUrl },
      openRegister: () => postgresPolicyRegister(databaseUrl, "test-workspace"),
    });
    expect(recorded.status).toBe("recorded");
    if (recorded.status !== "recorded") {
      return;
    }

    const pending = await database()
      .select({
        requirementText: policyVersions.requirementText,
        irHash: policyVersions.irHash,
        bundleDigest: policyVersions.bundleDigest,
        authorSub: policyVersions.authorSub,
        approverSub: policyVersions.approverSub,
        signatureValue: policyVersions.signatureValue,
      })
      .from(policyVersions)
      .where(eq(policyVersions.versionNumber, BigInt(recorded.versionNumber)));
    expect(pending[0]).toEqual({
      requirementText: SAMPLE_REQUIREMENT,
      irHash: addresses.irHash,
      bundleDigest: addresses.bundleDigest,
      authorSub: AUTHOR,
      // Proposing is not approving and not signing: the row is pending until somebody else acts.
      approverSub: null,
      signatureValue: null,
    });

    const approved = await governanceFor(APPROVER).approve(recorded.versionNumber);
    expect(approved).toEqual({ status: "approved", versionNumber: recorded.versionNumber });

    // Read back the way the passport reads it: by the IR address the live server enforces.
    const signed = await readSignedPolicyVersion(database(), {
      irHash: addresses.irHash,
      verifier,
    });
    expect(signed?.record.versionNumber).toBe(recorded.versionNumber);
    expect(signed?.record.authorSub).toBe(AUTHOR);
    expect(signed?.record.approverSub).toBe(APPROVER);
    expect(signed?.record.authorSub).not.toBe(signed?.record.approverSub);
    // The envelope itself, verified the way a regulator would verify it.
    expect(verifyPolicyVersion(signed, { verifier }).valid).toBe(true);
  });

  it("refuses the author as their own second pair of eyes", async () => {
    const databaseUrl = url ?? "";
    const recorded = await proposeSamplePolicy({
      readSession: () => Promise.resolve(session(AUTHOR)),
      database: { kind: "present", value: databaseUrl },
      openRegister: () => postgresPolicyRegister(databaseUrl, "test-workspace"),
    });
    expect(recorded.status).toBe("recorded");
    if (recorded.status !== "recorded") {
      return;
    }
    expect(await governanceFor(AUTHOR).approve(recorded.versionNumber)).toEqual({
      status: "self_approval",
    });
  });
});
