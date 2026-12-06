import { aroundAll } from "vitest";
import { inWorkspace } from "./workspace-context";
import { existsSync } from "node:fs";
import { fileURLToPath } from "node:url";

import {
  createDatabase,
  operatorAccounts,
  policyVersions,
  readDatabaseEnv,
  type Database,
} from "@mcpshield/db";
import { sql } from "drizzle-orm";
import { migrate } from "drizzle-orm/node-postgres/migrator";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

import { createBackend } from "./backend";

/**
 * The policy list against a real register, on a throwaway database migrated with the real
 * migrations. Outside the gate, like every test here that needs Postgres:
 *
 *   pnpm --filter @mcpshield/control-plane test:integration
 */

const ROOT_ENV_FILE = fileURLToPath(new URL("../../../../.env", import.meta.url));
const MIGRATIONS = fileURLToPath(new URL("../../../../packages/db/migrations", import.meta.url));

const AUTHOR = "aigerim@bank.example";
const APPROVER = "dana@bank.example";
const DEPLOYED_IR = "1".repeat(32);
const APPROVED_IR = "2".repeat(32);
const PENDING_IR = "3".repeat(32);
/** 64 bytes, as the register's CHECK demands of a signature. */
const SIGNATURE = new Uint8Array(64).fill(7);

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

let database: { readonly url: string; readonly name: string } | undefined;
let close: (() => Promise<void>) | undefined;

beforeAll(async () => {
  const name = `cp_policies_${String(process.pid)}`;
  await asAdmin(`DROP DATABASE IF EXISTS "${name}" WITH (FORCE)`);
  await asAdmin(`CREATE DATABASE "${name}"`);
  const url = new URL(serverUrl());
  url.pathname = `/${name}`;
  database = { url: url.toString(), name };

  const handle = createDatabase(database.url);
  close = handle.close;
  await migrate(handle.db, {
    migrationsFolder: MIGRATIONS,
    migrationsSchema: "drizzle",
    migrationsTable: "__drizzle_migrations",
  });
  await handle.db.execute(
    sql`insert into workspaces (id, name) values ('test-workspace', 'Test workspace')`,
  );
  await seed(handle.db);
}, 120_000);

afterAll(async () => {
  await close?.();
  if (database !== undefined) {
    await asAdmin(`DROP DATABASE IF EXISTS "${database.name}" WITH (FORCE)`);
  }
}, 60_000);

async function seed(db: Database): Promise<void> {
  // The author and the approver are foreign keys, so the register cannot name someone who is not
  // an operator. The password hash and the seed are shaped, not real: nothing here signs in.
  await db.insert(operatorAccounts).values(
    [AUTHOR, APPROVER].map((sub) => ({
      sub,
      email: sub,
      passwordHash: "scrypt$16384$8$1$c2FsdA$aGFzaA",
      totpSecret: new Uint8Array(60).fill(1),
      roles: ["operator"],
      active: true,
    })),
  );
  await db.execute(
    sql`insert into operator_memberships (workspace_id, sub, roles) select 'test-workspace', sub, roles from operator_accounts`,
  );
  await db.insert(policyVersions).values([
    {
      workspaceId: "test-workspace",
      versionNumber: 1n,
      requirementText: "Reconciliation agents may look up payments and submit findings.",
      irHash: DEPLOYED_IR,
      bundleDigest: "a".repeat(64),
      authorSub: AUTHOR,
      approverSub: APPROVER,
      approvedAt: new Date("2026-11-18T11:00:00.000Z"),
      signatureKeyId: "f".repeat(32),
      signatureValue: SIGNATURE,
    },
    {
      workspaceId: "test-workspace",
      versionNumber: 2n,
      requirementText: "Credit officers may read the dossier of clients in their own branch.",
      irHash: APPROVED_IR,
      bundleDigest: "b".repeat(64),
      authorSub: AUTHOR,
      approverSub: APPROVER,
      approvedAt: new Date("2026-11-19T12:30:00.000Z"),
      signatureKeyId: "e".repeat(32),
      signatureValue: SIGNATURE,
    },
    {
      // Proposed and not yet signed off: four eyes has only seen one pair.
      workspaceId: "test-workspace",
      versionNumber: 3n,
      requirementText: "Analysts‮may export loan portfolios for reporting.",
      irHash: PENDING_IR,
      bundleDigest: "c".repeat(64),
      authorSub: AUTHOR,
    },
  ]);
}

function backendFor(url: string) {
  return createBackend({ database: { kind: "present", value: url } });
}

describe("the policy list over a real register", () => {
  it("reads every version, newest first", async () => {
    const loaded = await backendFor(database?.url ?? "").policies();
    expect(loaded.source).toBe("live");
    if (loaded.source !== "live") {
      return;
    }
    expect(loaded.data.map((policy) => policy.versionNumber)).toEqual([3, 2, 1]);
    expect(loaded.data.map((policy) => policy.status)).toEqual(["pending", "approved", "approved"]);
  }, 30_000);

  it("names the version the live server is enforcing, and only that one", async () => {
    const loaded = await backendFor(database?.url ?? "").policies({
      irHash: DEPLOYED_IR,
      serverLabel: "credit-dossier",
    });
    if (loaded.source !== "live") {
      throw new Error(loaded.source);
    }
    const byVersion = new Map(loaded.data.map((policy) => [policy.versionNumber, policy]));
    expect(byVersion.get(1)?.status).toBe("deployed");
    expect(byVersion.get(1)?.deployedServer).toBe("credit-dossier");
    expect(byVersion.get(2)?.status).toBe("approved");
    expect(byVersion.get(2)?.deployedServer).toBeUndefined();
  }, 30_000);

  it("carries the author, the approver and the digests a regulator can match", async () => {
    const loaded = await backendFor(database?.url ?? "").policies();
    if (loaded.source !== "live") {
      throw new Error(loaded.source);
    }
    const approved = loaded.data.find((policy) => policy.versionNumber === 2);
    expect(approved?.authorSub).toBe(AUTHOR);
    expect(approved?.approverSub).toBe(APPROVER);
    expect(approved?.approvedAt).toBe("2026-11-19T12:30:00.000Z");
    expect(approved?.irHashPrefix).toBe("22222222");
    expect(approved?.bundleDigestPrefix).toBe("bbbbbbbb");
    expect(approved?.requirementHashPrefix).toMatch(/^[0-9a-f]{8}$/);

    const pending = loaded.data.find((policy) => policy.versionNumber === 3);
    expect(pending?.approverSub).toBeUndefined();
    expect(pending?.approvedAt).toBeUndefined();
    // The register does not constrain this text, so the override stored in row 3 has to be gone
    // by the time it reaches a screen.
    expect(pending?.name).not.toContain("‮");
    expect(pending?.name).toContain("Analystsmay export");
  }, 30_000);

  it("answers unavailable when the database refuses, never with sample policies", async () => {
    const url = new URL(database?.url ?? "");
    url.pathname = "/cp_policies_does_not_exist";
    const loaded = await backendFor(url.toString()).policies();
    expect(loaded).toEqual({ source: "unavailable", reason: "did_not_answer" });
  }, 30_000);
});

aroundAll((run) => inWorkspace("test-workspace", run));
