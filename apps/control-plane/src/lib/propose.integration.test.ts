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
import { sql } from "drizzle-orm";
import { migrate } from "drizzle-orm/node-postgres/migrator";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

import { proposePolicyVersion } from "./policy-register";
import { createPolicyProposer, postgresPolicyRegister } from "./propose";
import type { CheckState, GateSummary } from "./compile";
import type { SessionState } from "./session";

/**
 * A proposal against a real register, on a throwaway database migrated with the real migrations.
 * Outside the gate, like every test here that needs Postgres:
 *
 *   pnpm --filter @mcpshield/control-plane test:integration
 *
 * What only a real database can show: that the row satisfies every CHECK of `policy_versions`,
 * that two proposals racing each other get different numbers, that four eyes is refused by the
 * schema and not only by the screen, and that the audit chain holds the entry and verifies with
 * it in place.
 */

const ROOT_ENV_FILE = fileURLToPath(new URL("../../../../.env", import.meta.url));
const MIGRATIONS = fileURLToPath(new URL("../../../../packages/db/migrations", import.meta.url));

const AUTHOR = "aigerim@bank.example";
const STRANGER = "nobody@bank.example";
const REQUIREMENT = "Credit officers may read the dossier of clients in their own branch.";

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

beforeAll(async () => {
  name = `cp_propose_${String(process.pid)}`;
  await asAdmin(`DROP DATABASE IF EXISTS "${name}" WITH (FORCE)`);
  await asAdmin(`CREATE DATABASE "${name}"`);
  const target = new URL(serverUrl());
  target.pathname = `/${name}`;
  url = target.toString();

  const handle = createDatabase(url);
  db = handle.forWorkspace("test-workspace");
  close = handle.close;
  await migrate(handle.db, {
    migrationsFolder: MIGRATIONS,
    migrationsSchema: "drizzle",
    migrationsTable: "__drizzle_migrations",
  });
  await handle.db.execute(
    sql`insert into workspaces (id, name) values ('test-workspace', 'Test workspace')`,
  );
  // The author is a foreign key, so the register cannot name somebody who is not an operator.
  // The hash and the seed are shaped, not real: nothing in this file signs in.
  await handle.db.insert(operatorAccounts).values({
    sub: AUTHOR,
    email: AUTHOR,
    passwordHash: "scrypt$16384$8$1$c2FsdA$aGFzaA",
    totpSecret: new Uint8Array(60).fill(1),
    roles: ["operator"],
    active: true,
  });
  await handle.db.execute(sql`insert into operator_memberships (workspace_id, sub, roles)
    select 'test-workspace', sub, roles from operator_accounts`);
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

const GATE: GateSummary = {
  passed: true,
  defeated: 20,
  total: 20,
  categories: [{ label: "Argument tampering", defeated: 4, total: 4 }],
  attacks: [{ id: "argument.prototype_pollution", status: "defeated", vacuous: false }],
  durationMs: 1_000,
};

/**
 * A check that passed, with addresses. The real compiler and the real gate are exercised by
 * `compile.test.ts`; running them again here would add a minute to each case and prove the same
 * thing twice. What is real here is the register and the chain.
 */
function passingCheck(irHash: string): CheckState {
  return {
    status: "checked",
    checkedAt: 1_700_000_000_000,
    demoModel: true,
    rules: undefined,
    cedar: [{ id: "permit-0001", text: "permit(principal, action, resource);" }],
    gate: GATE,
    artifacts: { irHash, bundleDigest: "b".repeat(64) },
  };
}

function session(sub: string): SessionState {
  return {
    kind: "signed_in",
    session: {
      workspaceId: "test-workspace",
      workspaceName: "Test workspace",
      sub,
      email: sub,
      roles: ["operator"],
      role: "operator",
    },
  };
}

function proposerFor(sub: string, irHash: string) {
  return createPolicyProposer({
    readSession: () => Promise.resolve(session(sub)),
    database: { kind: "present", value: url ?? "" },
    check: () => Promise.resolve(passingCheck(irHash)),
    parseRequirement: () => REQUIREMENT,
    openRegister: () => postgresPolicyRegister(url ?? "", "test-workspace"),
  });
}

describe("proposing against a real register", () => {
  it("lands a pending, unsigned version and the next number", async () => {
    const first = await proposerFor(AUTHOR, "1".repeat(32)).propose(new FormData());
    expect(first).toEqual({ status: "recorded", versionNumber: 1 });

    const rows = await database().select().from(policyVersions);
    expect(rows).toHaveLength(1);
    const [row] = rows;
    expect(row?.versionNumber).toBe(1n);
    expect(row?.requirementText).toBe(REQUIREMENT);
    expect(row?.authorSub).toBe(AUTHOR);
    // Four eyes has seen one pair. A half-signed row does not exist in this schema.
    expect(row?.approverSub).toBeNull();
    expect(row?.approvedAt).toBeNull();
    expect(row?.signatureKeyId).toBeNull();
    expect(row?.signatureValue).toBeNull();

    const second = await proposerFor(AUTHOR, "2".repeat(32)).propose(new FormData());
    expect(second).toEqual({ status: "recorded", versionNumber: 2 });
  }, 60_000);

  it("gives racing proposals different numbers", async () => {
    // The writer locks the table before reading the maximum. Without that lock two transactions
    // read the same maximum and one of them is rejected on the primary key, so this is the probe
    // for the lock as much as it is the probe for the numbering.
    const before = await database().select().from(policyVersions);
    const racers = Array.from({ length: 6 }, (_value, index) =>
      proposePolicyVersion(database(), {
        requirementText: `Racing rule ${String(index)}.`,
        irHash: index.toString(16).padStart(32, "0"),
        bundleDigest: "c".repeat(64),
        authorSub: AUTHOR,
      }),
    );
    const results = await Promise.all(racers);
    expect(results.every((result) => result.ok)).toBe(true);
    const numbers = results.flatMap((result) => (result.ok ? [result.versionNumber] : []));
    expect(new Set(numbers).size).toBe(numbers.length);
    expect([...numbers].sort((a, b) => a - b)).toEqual(
      numbers.map((_value, index) => before.length + index + 1),
    );
  }, 60_000);

  it("refuses an author the register does not know as an operator", async () => {
    const outcome = await proposerFor(STRANGER, "9".repeat(32)).propose(new FormData());
    // The foreign key refuses it. A screen cannot be the thing that decides who is an operator.
    expect(outcome).toEqual({ status: "rejected" });
  }, 30_000);

  it("refuses a row the CHECKs would not accept, without touching the register", async () => {
    const before = await database().select().from(policyVersions);
    for (const bad of [
      { irHash: `ir-${"a".repeat(32)}` },
      { bundleDigest: "b".repeat(63) },
      { requirementText: "" },
      { requirementText: "x".repeat(2_001) },
    ]) {
      const result = await proposePolicyVersion(database(), {
        requirementText: REQUIREMENT,
        irHash: "d".repeat(32),
        bundleDigest: "e".repeat(64),
        authorSub: AUTHOR,
        ...bad,
      });
      expect(result.ok, JSON.stringify(bad)).toBe(false);
    }
    const after = await database().select().from(policyVersions);
    expect(after).toHaveLength(before.length);
  }, 30_000);

  it("writes nothing when the fresh check did not pass", async () => {
    const before = await database().select().from(policyVersions);
    const outcome = await createPolicyProposer({
      readSession: () => Promise.resolve(session(AUTHOR)),
      database: { kind: "present", value: url ?? "" },
      check: () =>
        Promise.resolve({
          status: "checked",
          checkedAt: 0,
          demoModel: true,
          rules: undefined,
          cedar: [],
          gate: { ...GATE, passed: false, defeated: 19 },
        }),
      parseRequirement: () => REQUIREMENT,
      openRegister: () => postgresPolicyRegister(url ?? "", "test-workspace"),
    }).propose(new FormData());
    expect(outcome).toEqual({ status: "not_ready" });
    expect(await database().select().from(policyVersions)).toHaveLength(before.length);
  }, 30_000);
});

describe("the audit chain after a proposal", () => {
  it("holds one entry per recorded version, naming the version and the policy", async () => {
    const events = await database()
      .select({
        eventType: auditEvents.eventType,
        toolName: auditEvents.toolName,
        payload: auditEvents.payload,
        sequenceNumber: auditEvents.sequenceNumber,
      })
      .from(auditEvents)
      .orderBy(auditEvents.sequenceNumber);

    const proposals = events.filter((event) => event.eventType === "policy_proposed");
    // Three recorded proposals so far: two in the first case, one under the stranger failed
    // before the register, and the racers wrote rows without going through the proposer.
    expect(proposals).toHaveLength(2);
    for (const event of proposals) {
      // An operator event names no tool, and the schema ties that to the event type.
      expect(event.toolName).toBeNull();
      const payload = event.payload as Record<string, unknown>;
      expect(payload["operatorSub"]).toBe(AUTHOR);
      expect(payload["irHash"]).toMatch(/^[0-9a-f]{32}$/);
      expect(typeof payload["versionNumber"]).toBe("number");
      expect(payload["outcome"]).toBe("success");
      // Nothing of the rule itself: the entry says a version was proposed, not what it allows.
      expect(JSON.stringify(payload)).not.toContain("Credit officers");
    }
    expect(
      proposals.map((event) => (event.payload as { versionNumber: number }).versionNumber),
    ).toEqual([1, 2]);

    // Sequence numbers are continuous, so nothing was written outside the chain.
    expect(events.map((event) => event.sequenceNumber)).toEqual(
      events.map((_event, index) => BigInt(index + 1)),
    );
  }, 60_000);

  it("verifies with the entries in place", async () => {
    const report = await verifyAuditChain({ db: database(), timeoutMs: 30_000 });
    expect(report.valid).toBe(true);
    expect(report.firstBreakAt).toBeUndefined();
  }, 60_000);
});
