import {
  agents,
  auditEvents,
  conversations,
  createDatabase,
  operatorAccounts,
  operatorMemberships,
  organizationApplications,
  policyVersions,
  workspaces,
} from "@mcpshield/db";
import { eq, sql } from "drizzle-orm";
import { expect, it } from "vitest";

import { createPostgresAuditSink } from "./postgres-sink";
import { sampleEvents } from "./test-chain";
import { createTestDatabase } from "./test-database";
import { verifyAuditChain } from "./verify";

it("isolates company data, audit chains and privileges on a shared connection pool", async () => {
  const database = await createTestDatabase("workspace_isolation");
  const handle = createDatabase(database.url);
  try {
    await handle.db.insert(workspaces).values([
      { id: "alpha", name: "Alpha" },
      { id: "beta", name: "Beta" },
    ]);
    for (const id of ["alpha", "beta"]) {
      const sub = `${id}@example.org`;
      await handle.db.insert(operatorAccounts).values({
        sub,
        email: sub,
        passwordHash: "oauth:google",
        provider: "google",
        mfaRequired: false,
        roles: ["reviewer"],
      });
      await handle.db
        .insert(operatorMemberships)
        .values({ workspaceId: id, sub, roles: ["admin"] });
    }

    await expect(handle.identity.select().from(policyVersions)).rejects.toThrow();
    await expect(handle.identity.select().from(auditEvents)).rejects.toThrow();
    await expect(handle.identity.select().from(operatorMemberships)).rejects.toThrow();
    const directory = await handle.identity.execute(
      sql`SELECT * FROM evorra_operator_access('alpha@example.org', NULL)`,
    );
    expect(directory.rows).toEqual([{ workspace_id: "alpha", roles: ["admin"], name: "Alpha" }]);
    await handle.db.insert(organizationApplications).values({
      applicant: "alpha@example.org",
      legalName: "Alpha",
      jurisdiction: "US",
      registrationNumber: "123",
    });
    expect(await handle.identity.select().from(organizationApplications)).toEqual([]);
    await handle.identity.transaction(async (tx) => {
      await tx.execute(sql`SET LOCAL evorra.application_actor = 'beta@example.org'`);
      expect(await tx.select().from(organizationApplications)).toEqual([]);
    });
    await handle.identity.transaction(async (tx) => {
      await tx.execute(sql`SET LOCAL evorra.application_actor = 'alpha@example.org'`);
      expect(await tx.select().from(organizationApplications)).toHaveLength(1);
    });
    const alpha = handle.forWorkspace("alpha");
    const beta = handle.forWorkspace("beta");
    for (const [workspaceId, db] of [
      ["alpha", alpha],
      ["beta", beta],
    ] as const) {
      await db.insert(agents).values({ id: "support", workspaceId, name: "Support" });
      await db.insert(conversations).values({
        id: "case",
        workspaceId,
        agentId: "support",
        contactRef: `${workspaceId}-contact`,
      });
    }
    expect(await alpha.select({ contact: conversations.contactRef }).from(conversations)).toEqual([
      { contact: "alpha-contact" },
    ]);
    await beta.insert(agents).values({ id: "beta-only", workspaceId: "beta", name: "Beta team" });
    await expect(
      alpha
        .insert(conversations)
        .values({ id: "wrong", workspaceId: "alpha", agentId: "beta-only", contactRef: "other" }),
    ).rejects.toThrow();
    const workspacesSeen = await Promise.all(
      [alpha, beta, alpha, beta].map(async (db) =>
        (await db.select({ id: workspaces.id }).from(workspaces)).map((row) => row.id),
      ),
    );
    expect(workspacesSeen).toEqual([["alpha"], ["beta"], ["alpha"], ["beta"]]);
    expect(await alpha.select({ sub: operatorAccounts.sub }).from(operatorAccounts)).toEqual([
      { sub: "alpha@example.org" },
    ]);
    await expect(
      alpha.select({ secret: operatorAccounts.passwordHash }).from(operatorAccounts),
    ).rejects.toThrow();
    const legacyEvents = sampleEvents(1);
    for (const event of legacyEvents) {
      await createPostgresAuditSink({ db: database.db }).record(event);
    }
    for (const [db, count] of [
      [alpha, 2],
      [beta, 3],
    ] as const) {
      const sink = createPostgresAuditSink({ db });
      for (const event of sampleEvents(count)) await sink.record(event);
      expect(await verifyAuditChain({ db })).toMatchObject({ valid: true, checked: count });
      const rows = await db
        .select({ sequence: auditEvents.sequenceNumber })
        .from(auditEvents)
        .orderBy(auditEvents.sequenceNumber);
      expect(rows.map((row) => row.sequence)).toEqual(count === 2 ? [1n, 2n] : [1n, 2n, 3n]);
    }

    const policy = {
      versionNumber: 1n,
      requirementText: "Only authorized staff",
      irHash: "a".repeat(32),
      bundleDigest: "b".repeat(64),
      authorSub: "alpha@example.org",
    };
    await alpha.insert(policyVersions).values(policy);
    await expect(alpha.update(policyVersions).set({ policyIr: {} })).rejects.toThrow();

    await expect(beta.insert(policyVersions).values(policy)).rejects.toThrow();
    await expect(
      alpha.insert(policyVersions).values({ ...policy, workspaceId: "beta", versionNumber: 2n }),
    ).rejects.toThrow();
    expect(await beta.select().from(policyVersions)).toEqual([]);
    await beta.insert(policyVersions).values({ ...policy, authorSub: "beta@example.org" });
    const members = await alpha
      .update(operatorMemberships)
      .set({ active: false })
      .where(eq(operatorMemberships.sub, "beta@example.org"))
      .returning({ sub: operatorMemberships.sub });
    expect(members).toEqual([]);

    await expect(
      alpha.transaction(async (tx) => {
        await tx.execute(sql`SELECT 1 / 0`);
      }),
    ).rejects.toThrow();
    const context = await handle.db.execute(sql`SELECT current_user AS actor,
      nullif(current_setting('evorra.workspace_id', true), '') AS workspace`);
    expect(context.rows[0]).toMatchObject({ workspace: null });
    expect(context.rows[0]?.["actor"]).not.toBe("evorra_workspace");
    await handle.db
      .update(workspaces)
      .set({ status: "suspended" })
      .where(eq(workspaces.id, "alpha"));
    expect(await alpha.select().from(policyVersions)).toEqual([]);
    expect(await beta.select().from(policyVersions)).toHaveLength(1);
  } finally {
    await handle.close();
    await database.dispose();
  }
});
