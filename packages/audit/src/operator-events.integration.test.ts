import {
  createHash,
  generateKeyPairSync,
  sign as nodeSign,
  verify as nodeVerify,
} from "node:crypto";

import {
  auditEvents,
  createDatabase,
  operatorAccounts,
  policyVersions,
  workspaces,
} from "@mcpshield/db";
import { asc, eq } from "drizzle-orm";
import { afterEach, describe, expect, it } from "vitest";

import {
  createCheckpointWriter,
  type CheckpointSigner,
  type CheckpointVerifier,
  type SignedCheckpoint,
} from "./checkpoints";
import { AuditError } from "./errors";
import {
  buildOperatorEvent,
  createOperatorAuditWriter,
  recordOperatorAction,
} from "./operator-events";
import { createPostgresAuditSink } from "./postgres-sink";
import { createTestDatabase, type TestDatabase } from "./test-database";
import type { AuditEvent } from "./types";
import { verifyAuditChain } from "./verify";

/**
 * Requires a live Postgres (pnpm db:up && pnpm db:migrate); not part of the main gate.
 *
 * The claim under test is the one that justifies putting operator actions in `audit_events` at
 * all: one chain, one verification and one set of signed checkpoints cover an operator's
 * decisions and an agent's calls **together, in the order they happened**. A separate operator
 * log would not have been able to prove that ordering.
 */

const databases: TestDatabase[] = [];

afterEach(async () => {
  await Promise.all(databases.splice(0).map((database) => database.dispose()));
});

function keysOf(): { readonly signer: CheckpointSigner; readonly verifier: CheckpointVerifier } {
  const pair = generateKeyPairSync("ed25519");
  const spki = pair.publicKey.export({ format: "der", type: "spki" });
  const keyId = createHash("sha256").update(spki).digest("hex").slice(0, 32);
  return {
    signer: {
      algorithm: "ed25519",
      keyId,
      sign: (message) => new Uint8Array(nodeSign(null, message, pair.privateKey)),
    },
    verifier: {
      algorithm: "ed25519",
      keyId,
      verify: (message, signature) => nodeVerify(null, message, pair.publicKey, signature),
    },
  };
}

/** The signed envelope as a verifier holds it, read back from the table the writer wrote. */
async function storedCheckpoints(database: TestDatabase): Promise<SignedCheckpoint[]> {
  const result = await database.run(
    "select sequence_number, encode(hash,'hex') as hash, recorded_at, signature_key_id, encode(signature_value,'base64') as sig from audit_checkpoints order by sequence_number",
  );
  return result.rows.map((row) => {
    const r = row as Record<string, unknown>;
    return {
      checkpoint: {
        version: "checkpoint-v1" as const,
        sequenceNumber: Number(r["sequence_number"]),
        hash: String(r["hash"]),
        recordedAt: new Date(String(r["recorded_at"])).toISOString(),
      },
      signature: {
        algorithm: "ed25519" as const,
        keyId: String(r["signature_key_id"]),
        value: Buffer.from(String(r["sig"]), "base64").toString("base64url"),
      },
    };
  });
}

function agentEvent(index: number): AuditEvent {
  return {
    kind: "authorize",
    requestId: `1111111${String(index)}-2222-4333-8444-555555555555`,
    toolName: "credit-dossier-read",
    decision: "allow",
    reasons: ["permit-0001"],
    agentId: "credit-bot",
    timestamp: new Date(Date.UTC(2026, 10, 28, 9, index, 0)),
  };
}

const SUB_AUTHOR = "author@bank.example";
const SUB_APPROVER = "approver@bank.example";
/**
 * Deliberately not seeded into `operator_accounts`. An invitation is recorded before the account
 * it concerns exists, and `audit_events` carries no foreign key to the register — the chain says
 * what was done, and the register says who exists now.
 */
const SUB_NEWCOMER = "newcomer@bank.example";
const HASH = "scrypt$16384$8$1$c2FsdHNhbHRzYWx0c2E=$aGFzaGhhc2hoYXNoaGFzaGhhc2hoYXNoaGFzaGg=";

async function seedOperators(database: TestDatabase): Promise<void> {
  await database.db.insert(operatorAccounts).values([
    {
      sub: SUB_AUTHOR,
      email: SUB_AUTHOR,
      passwordHash: HASH,
      totpSecret: new Uint8Array(60).fill(7),
      roles: ["operator"],
    },
    {
      sub: SUB_APPROVER,
      email: SUB_APPROVER,
      passwordHash: HASH,
      totpSecret: new Uint8Array(60).fill(9),
      roles: ["reviewer"],
    },
  ]);
}

describe("operator events on the real chain", () => {
  it("interleaves operator and agent records in one verifiable chain", async () => {
    const database = await createTestDatabase("operator_events");
    databases.push(database);
    await seedOperators(database);

    const sink = createPostgresAuditSink({ db: database.db });
    const operator = createOperatorAuditWriter({ db: database.db });

    // The order a deployment actually produces: someone is invited and activates their account,
    // a policy is proposed and approved, the agent then makes calls under it, the deployment is
    // recorded afterwards, and the account changes hands and is finally closed.
    await recordOperatorAction(operator, {
      kind: "operator_invited",
      operatorSub: SUB_AUTHOR,
      subjectSub: SUB_NEWCOMER,
      roles: ["reviewer"],
      outcome: "success",
    });
    await recordOperatorAction(operator, {
      kind: "operator_activated",
      operatorSub: SUB_NEWCOMER,
      subjectSub: SUB_NEWCOMER,
      roles: ["reviewer"],
      outcome: "success",
    });
    await recordOperatorAction(operator, {
      kind: "policy_proposed",
      operatorSub: SUB_AUTHOR,
      outcome: "success",
      versionNumber: 1,
      irHash: "a".repeat(32),
    });
    await recordOperatorAction(operator, {
      kind: "policy_approved",
      operatorSub: SUB_APPROVER,
      outcome: "success",
      versionNumber: 1,
      irHash: "a".repeat(32),
    });
    for (let index = 1; index <= 10; index += 1) {
      await sink.record(agentEvent(index));
    }
    await recordOperatorAction(operator, {
      kind: "policy_deployed",
      operatorSub: SUB_AUTHOR,
      outcome: "success",
      versionNumber: 1,
      irHash: "a".repeat(32),
    });
    await recordOperatorAction(operator, {
      kind: "operator_login",
      operatorSub: SUB_APPROVER,
      outcome: "invalid_totp",
    });
    await recordOperatorAction(operator, {
      kind: "role_changed",
      operatorSub: SUB_AUTHOR,
      subjectSub: SUB_NEWCOMER,
      fromRoles: ["reviewer"],
      toRoles: ["operator"],
      outcome: "success",
    });
    await recordOperatorAction(operator, {
      kind: "operator_deactivated",
      operatorSub: SUB_AUTHOR,
      subjectSub: SUB_NEWCOMER,
      outcome: "success",
    });

    const report = await verifyAuditChain({ db: database.db });
    expect(report.valid).toBe(true);
    expect(report.checked).toBe(18);
    expect(report.firstBreakAt).toBeUndefined();

    // The ordering a single chain proves: both approvals precede every agent call, and the
    // deployment follows them.
    const rows = await database.db
      .select({
        sequenceNumber: auditEvents.sequenceNumber,
        eventType: auditEvents.eventType,
        toolName: auditEvents.toolName,
      })
      .from(auditEvents)
      .orderBy(asc(auditEvents.sequenceNumber));
    expect(rows.map((row) => row.eventType)).toEqual([
      "operator_invited",
      "operator_activated",
      "policy_proposed",
      "policy_approved",
      ...Array.from({ length: 10 }, () => "authorize"),
      "policy_deployed",
      "operator_login",
      "role_changed",
      "operator_deactivated",
    ]);
    // Only the agent rows name a tool; the eight operator rows carry NULL, which the CHECK of
    // migration 0007 ties to their event type.
    expect(rows.filter((row) => row.toolName === null)).toHaveLength(8);
    expect(new Set(rows.filter((row) => row.toolName !== null).map((row) => row.toolName))).toEqual(
      new Set(["credit-dossier-read"]),
    );
  });

  it("is covered by one signed checkpoint over the mixed chain", async () => {
    const database = await createTestDatabase("operator_checkpoint");
    databases.push(database);
    await seedOperators(database);

    const sink = createPostgresAuditSink({ db: database.db });
    const operator = createOperatorAuditWriter({ db: database.db });
    await recordOperatorAction(operator, {
      kind: "policy_approved",
      operatorSub: SUB_APPROVER,
      outcome: "success",
      versionNumber: 1,
      irHash: "a".repeat(32),
    });
    for (let index = 1; index <= 5; index += 1) {
      await sink.record(agentEvent(index));
    }

    const keys = keysOf();
    const writer = createCheckpointWriter({
      db: database.db,
      signer: keys.signer,
      verifier: keys.verifier,
      policy: { minEventsBetween: 1, minIntervalMs: 1_000 },
      clock: () => Date.UTC(2026, 10, 28, 10, 0, 0),
    });
    const tick = await writer.tick();
    expect(tick.written).toBe(true);
    if (!tick.written) {
      throw new Error(tick.reason);
    }
    // The checkpoint anchors the head of the mixed chain: sequence 6, the last agent call.
    expect(tick.checkpoint.sequenceNumber).toBe(6);

    // The writer returns the checkpoint it signed; the signed envelope is what a verifier holds,
    // so it is read back from the table the writer wrote it to.
    const stored = await storedCheckpoints(database);
    expect(stored).toHaveLength(1);
    const anchored = await verifyAuditChain({
      db: database.db,
      expectedCheckpoints: stored,
      checkpointVerifier: keys.verifier,
    });
    expect(anchored.valid).toBe(true);
    expect(anchored.anchored).toBe(true);
  });

  it("records a policy version's author and approver, and the register holds the pair", async () => {
    const database = await createTestDatabase("operator_versions");
    databases.push(database);
    await seedOperators(database);

    const operator = createOperatorAuditWriter({ db: database.db });
    await database.db.insert(policyVersions).values({
      versionNumber: 1n,
      requirementText: "Credit officers may read dossiers of their own branch in working hours.",
      irHash: "a".repeat(32),
      bundleDigest: "b".repeat(64),
      authorSub: SUB_AUTHOR,
    });
    const proposed = await recordOperatorAction(operator, {
      kind: "policy_proposed",
      operatorSub: SUB_AUTHOR,
      outcome: "success",
      versionNumber: 1,
      irHash: "a".repeat(32),
    });

    // Four eyes: the approver is not the author, and the database refuses it if they are.
    await database.db
      .update(policyVersions)
      .set({
        approverSub: SUB_APPROVER,
        approvedAt: new Date(Date.UTC(2026, 10, 28, 9, 30, 0)),
        signatureKeyId: "0".repeat(32),
        signatureValue: new Uint8Array(64).fill(3),
      })
      .where(eq(policyVersions.versionNumber, 1n));
    const approved = await recordOperatorAction(operator, {
      kind: "policy_approved",
      operatorSub: SUB_APPROVER,
      outcome: "success",
      versionNumber: 1,
      irHash: "a".repeat(32),
    });

    const [version] = await database.db.select().from(policyVersions);
    expect(version?.authorSub).toBe(SUB_AUTHOR);
    expect(version?.approverSub).toBe(SUB_APPROVER);
    expect(version?.signatureValue).toHaveLength(64);
    // Two different operators, recorded as two events in one chain.
    expect([proposed.operatorSub, approved.operatorSub]).toEqual([SUB_AUTHOR, SUB_APPROVER]);
    const report = await verifyAuditChain({ db: database.db });
    expect(report.valid).toBe(true);
    expect(report.checked).toBe(2);
  });
});

describe("findings of the step 20a review", () => {
  it("lets neither writer append the other's half of the chain", async () => {
    const database = await createTestDatabase("operator_writer_scope");
    databases.push(database);
    const sink = createPostgresAuditSink({ db: database.db });
    const operator = createOperatorAuditWriter({ db: database.db });
    const login = buildOperatorEvent({
      kind: "operator_login",
      operatorSub: SUB_AUTHOR,
      outcome: "success",
    });

    // The exploit this closes: the factory holds an `AuditSink` and nothing else, and a factory
    // that was compromised must not be able to append a record saying an operator approved a
    // policy. The type says so; this says so at runtime too.
    await expect(sink.record(login as unknown as AuditEvent)).rejects.toThrow(AuditError);
    await expect(
      operator.record(agentEvent(1) as unknown as Parameters<typeof operator.record>[0]),
    ).rejects.toThrow(AuditError);

    // Each writer still appends its own, and the chain holds both.
    await sink.record(agentEvent(1));
    await operator.record(login);
    const rows = await database.db
      .select({ eventType: auditEvents.eventType })
      .from(auditEvents)
      .orderBy(asc(auditEvents.sequenceNumber));
    expect(rows.map((row) => row.eventType)).toEqual(["authorize", "operator_login"]);
    expect((await verifyAuditChain({ db: database.db })).valid).toBe(true);
  });
});

describe("tenant_provisioned on the platform chain (migration 0015)", () => {
  it("links between two logins under evorra_admission, apart from every tenant chain", async () => {
    const database = await createTestDatabase("tenant_provisioned");
    databases.push(database);
    const handle = createDatabase(database.url);
    try {
      // A tenant with a chain of its own, written the way the console writes one.
      await database.db.insert(workspaces).values({ id: "bank", name: "Test Bank" });
      await createOperatorAuditWriter({ db: handle.forWorkspace("bank") }).record(
        buildOperatorEvent({ kind: "operator_login", operatorSub: SUB_AUTHOR, outcome: "success" }),
      );

      const platform = createOperatorAuditWriter({ db: handle.admission });
      const login = () =>
        buildOperatorEvent({
          kind: "operator_login",
          operatorSub: SUB_APPROVER,
          outcome: "success",
        });
      await platform.record(login());
      await platform.record(
        buildOperatorEvent({
          kind: "tenant_provisioned",
          operatorSub: SUB_APPROVER,
          outcome: "success",
          applicationId: "app_AAAAAAAAAAAAAAAAAAAAAA",
          workspaceId: "kaspi-bank",
        }),
      );
      await platform.record(login());

      // The admission role sees the platform chain and nothing else: three rows, numbered from 1.
      const seen = await handle.admission
        .select({
          sequenceNumber: auditEvents.sequenceNumber,
          eventType: auditEvents.eventType,
          toolName: auditEvents.toolName,
          workspaceId: auditEvents.workspaceId,
        })
        .from(auditEvents)
        .orderBy(asc(auditEvents.sequenceNumber));
      expect(seen).toEqual([
        { sequenceNumber: 1n, eventType: "operator_login", toolName: null, workspaceId: null },
        { sequenceNumber: 2n, eventType: "tenant_provisioned", toolName: null, workspaceId: null },
        { sequenceNumber: 3n, eventType: "operator_login", toolName: null, workspaceId: null },
      ]);
      const payload = await database.run(
        "select payload->>'applicationId' as application, payload->>'workspaceId' as workspace from audit_events where event_type = 'tenant_provisioned'",
      );
      expect(payload.rows).toEqual([
        { application: "app_AAAAAAAAAAAAAAAAAAAAAA", workspace: "kaspi-bank" },
      ]);

      expect((await verifyAuditChain({ db: handle.admission })).valid).toBe(true);
      const tenant = await verifyAuditChain({ db: handle.forWorkspace("bank") });
      expect(tenant.valid).toBe(true);
      expect(tenant.head?.sequenceNumber).toBe(1n);
    } finally {
      await handle.close();
    }
  });
});
