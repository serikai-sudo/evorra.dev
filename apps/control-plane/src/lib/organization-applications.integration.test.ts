import { randomUUID } from "node:crypto";
import { fileURLToPath } from "node:url";

import {
  auditEvents,
  createDatabase,
  operatorAccounts,
  organizationApplications,
  policyVersions,
  readDatabaseEnv,
  workspaces,
  type DatabaseHandle,
} from "@mcpshield/db";
import { eq, sql } from "drizzle-orm";
import { migrate } from "drizzle-orm/node-postgres/migrator";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

import {
  pendingOrganizationReviews,
  readOrganizationApplication,
  reviewOrganizationApplication,
  submitOrganizationApplication,
} from "./organization-applications";

const issuer = "verification@example.test";
const alice = "alice@example.test";
const bob = "bob@example.test";
const charlie = "charlie@example.test";
const dbName = `evorra_application_${randomUUID().replaceAll("-", "")}`;
let admin: DatabaseHandle;
let handle: DatabaseHandle;

beforeAll(async () => {
  const url = new URL(readDatabaseEnv(process.env).DATABASE_URL);
  admin = createDatabase(url.href);
  await admin.db.execute(sql.raw(`create database "${dbName}"`));
  url.pathname = `/${dbName}`;
  handle = createDatabase(url.href);
  await migrate(handle.db, {
    migrationsFolder: fileURLToPath(new URL("../../../../packages/db/migrations", import.meta.url)),
  });
  for (const sub of [issuer, alice, bob, charlie]) {
    await handle.db.insert(operatorAccounts).values({
      sub,
      email: sub,
      provider: "password",
      passwordHash: "scrypt$fixture",
      totpSecret: sub === issuer ? new Uint8Array(48) : null,
      mfaRequired: sub === issuer,
      roles: sub === issuer ? ["admin"] : ["reviewer"],
    });
  }
});

afterAll(async () => {
  await handle.close();
  try {
    await admin.db.execute(sql.raw(`drop database if exists "${dbName}"`));
  } finally {
    await admin.close();
  }
});

async function request(applicant: string, registrationNumber: string) {
  expect(
    await submitOrganizationApplication(handle.identity, applicant, {
      legalName: "Registered Company",
      jurisdiction: "kz",
      registrationNumber,
    }),
  ).toBe("submitted");
  const row = await readOrganizationApplication(handle.identity, applicant);
  if (!row) throw new Error("missing_application");
  return row;
}

describe("organization verification", () => {
  it("withholds approval until a different platform reviewer confirms the representative", async () => {
    const self = await request(issuer, "REVIEWER");
    expect(
      await reviewOrganizationApplication(
        handle.identity,
        issuer,
        issuer,
        self.id,
        "approve",
        self.confirmation,
      ),
    ).toBe("forbidden");
    const row = await request(alice, "A001");
    expect(await handle.identity.select().from(organizationApplications)).toHaveLength(0);
    const visible = await handle.identity.transaction(async (tx) => {
      await tx.execute(sql`select set_config('evorra.application_actor', ${alice}, true)`);
      return tx
        .select({ applicant: organizationApplications.applicant })
        .from(organizationApplications);
    });
    expect(visible).toEqual([{ applicant: alice }]);

    expect(await pendingOrganizationReviews(handle.identity, bob, issuer)).toBeUndefined();
    expect(await pendingOrganizationReviews(handle.identity, alice, alice)).toBeUndefined();
    const pending = await pendingOrganizationReviews(handle.identity, issuer, issuer);
    expect(pending?.find((item) => item.id === row.id)).not.toHaveProperty("confirmation");
    expect(
      await reviewOrganizationApplication(
        handle.identity,
        issuer,
        issuer,
        row.id,
        "approve",
        self.confirmation,
      ),
    ).toBe("invalid");
    expect((await readOrganizationApplication(handle.identity, alice))?.workspaceId).toBeNull();
    expect(
      await reviewOrganizationApplication(handle.identity, issuer, issuer, row.id, "reject", ""),
    ).toBe("rejected");
    expect(
      await reviewOrganizationApplication(
        handle.identity,
        issuer,
        issuer,
        row.id,
        "approve",
        row.confirmation,
      ),
    ).toBe("rejected");
  });

  it("provisions once on concurrent review and rolls back a duplicate registered company", async () => {
    const row = await request(bob, "B002");
    const approve = () =>
      reviewOrganizationApplication(
        handle.identity,
        issuer,
        issuer,
        row.id,
        "approve",
        row.confirmation,
      );
    expect(await Promise.all([approve(), approve()])).toEqual(["approved", "approved"]);
    const id = `org-${row.id}`;
    expect((await readOrganizationApplication(handle.identity, bob))?.workspaceId).toBe(id);
    const policy = await handle.db
      .select()
      .from(policyVersions)
      .where(eq(policyVersions.workspaceId, id));
    expect(policy).toHaveLength(1);
    expect(policy[0]?.versionNumber).toBe(1n);
    expect(policy[0]?.policyIr).toMatchObject({ version: "ir-v1", rules: [] });
    const audit = await handle.db.select().from(auditEvents).where(eq(auditEvents.workspaceId, id));
    expect(audit.map((event) => event.sequenceNumber)).toEqual([1n]);
    const access = await handle.db.execute(
      sql`select roles from evorra_operator_access(${bob}, ${id})`,
    );
    expect(access.rows).toEqual([{ roles: ["admin"] }]);
    const duplicate = await request(charlie, "b002");
    expect(
      await reviewOrganizationApplication(
        handle.identity,
        issuer,
        issuer,
        duplicate.id,
        "approve",
        duplicate.confirmation,
      ),
    ).toBe("conflict");
    expect(
      await handle.db
        .select()
        .from(workspaces)
        .where(eq(workspaces.id, `org-${duplicate.id}`)),
    ).toHaveLength(0);
    expect((await readOrganizationApplication(handle.identity, charlie))?.status).toBe("pending");
  });
});
