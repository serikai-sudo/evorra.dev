import { verifyAuditChain } from "@mcpshield/audit";
import {
  auditEvents,
  createDatabase,
  operatorAccounts,
  operatorMemberships,
  workspaces,
  roleChangeProposals,
  tenantApplications,
  tenantApplicationSignals,
  type Database,
} from "@mcpshield/db";
import { hashPassword, wrapTotpSecret } from "@mcpshield/identity";
import { and, asc, eq, sql } from "drizzle-orm";
import { migrate } from "drizzle-orm/node-postgres/migrator";
import { createHmac } from "node:crypto";
import { fileURLToPath } from "node:url";

/**
 * The register the hosted-db journey runs against: a throwaway database named by the config,
 * migrated with the real migrations, holding one operator with a password and a TOTP seed. The
 * values are test values and nothing more; the seed is the RFC 6238 test secret.
 */

export const OPERATOR_SUB = "e2e.officer@bank.example";
export const OPERATOR_PASSWORD = "operator passphrase for e2e";
/** `12345678901234567890` in base32: the secret of the RFC 6238 test vectors. */
export const OPERATOR_SEED = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";

/**
 * The admin of the onboarding journey. A second row rather than a second role on the operator:
 * that row is asserted byte for byte by the Google cases, and an admin is also the only account
 * that may reach the invite panel, so the two concerns stay separable.
 */
export const ADMIN_SUB = "e2e.admin@bank.example";
export const ADMIN_PASSWORD = "admin passphrase for e2e";
/** `abcdefghijklmnopqrst` in base32. Deliberately not the operator's seed. */
export const ADMIN_SEED = "MFRGGZDFMZTWQ2LKNNWG23TPOBYXE43U";

export const INVITED_SUB = "invited.joiner@bank.example";
export const INVITED_PASSWORD = "the joiner picks this one";

/**
 * The second admin of the role-change journey, seeded on demand rather than with the other two.
 *
 * Granting `admin` takes two admins, so that journey needs a register with two — and the files
 * that assert a row byte for byte must keep getting the register they were written against. One
 * call from one spec is the smallest way to say both.
 */
export const SECOND_ADMIN_SUB = "e2e.second@bank.example";
export const SECOND_ADMIN_PASSWORD = "second admin passphrase for e2e";
/** `tsrqponmlkjihgfedcba` in base32. Deliberately neither of the other two seeds. */
export const SECOND_ADMIN_SEED = "ORZXQ6LPOBZG6ZDFMZTWQ2LKNNWG233Q";

export const NEWCOMER_SUB = "newcomer@demo.example";
export const NEWCOMER_PASSWORD = "twelve characters at least";
/** Mixed case on purpose: the register must hold it lower cased. */
export const VISITOR_EMAIL = "Visitor@Demo.Example";
export const VISITOR_SUB = "visitor@demo.example";

export const GOOGLE_FAILED =
  "Sign in with Google did not complete. Try again, or use your password.";
export const CREATE_FAILED = "Could not create an account with those details.";

const MIGRATIONS = fileURLToPath(new URL("../../../../packages/db/migrations", import.meta.url));
/** Cheap on purpose; the record is self-describing, so the server verifies it as it is. */
const CHEAP = { cost: 1024, blockSize: 8, parallelization: 1 } as const;

function required(name: string): string {
  const value = process.env[name];
  if (value === undefined || value === "") {
    throw new Error(`${name} is set by playwright.hosted-db.config.ts`);
  }
  return value;
}

export function fakeGoogle(): string {
  return required("E2E_FAKE_GOOGLE");
}

/** RFC 6238 over the seed, from the definition rather than from the code under test. */
export function totpCodeFor(secretBase32: string, nowMs: number): string {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  let bits = "";
  for (const char of secretBase32.replace(/=+$/u, "")) {
    bits += alphabet.indexOf(char).toString(2).padStart(5, "0");
  }
  const bytes = Buffer.from((bits.match(/.{8}/gu) ?? []).map((byte) => Number.parseInt(byte, 2)));
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(Math.floor(nowMs / 1000 / 30)));
  const mac = createHmac("sha1", bytes).update(counter).digest();
  const offset = mac.readUInt8(mac.length - 1) & 0x0f;
  const value = mac.readUInt32BE(offset) & 0x7f_ff_ff_ff;
  return (value % 1_000_000).toString().padStart(6, "0");
}

async function asAdmin(statement: string): Promise<void> {
  const admin = createDatabase(required("E2E_SERVER_DATABASE_URL"));
  try {
    await admin.db.execute(sql.raw(statement));
  } finally {
    await admin.close();
  }
}

async function withRegister<T>(
  run: (db: Database) => Promise<T>,
  workspaceId?: string,
): Promise<T> {
  const handle = createDatabase(required("E2E_DATABASE_URL"), workspaceId);
  try {
    return await run(handle.db);
  } finally {
    await handle.close();
  }
}

/** Creates the database the server was pointed at, migrates it and seeds the operator. */
export async function createRegister(): Promise<void> {
  const name = required("E2E_DATABASE_NAME");
  await asAdmin(`DROP DATABASE IF EXISTS "${name}" WITH (FORCE)`);
  await asAdmin(`CREATE DATABASE "${name}"`);
  await withRegister(async (db) => {
    await migrate(db, {
      migrationsFolder: MIGRATIONS,
      migrationsSchema: "drizzle",
      migrationsTable: "__drizzle_migrations",
    });
    // As the seed script inserts them: provider and mfa_required come from the defaults of 0006.
    await db
      .insert(operatorAccounts)
      .values([
        seedRow(OPERATOR_SUB, OPERATOR_PASSWORD, OPERATOR_SEED, "operator"),
        seedRow(ADMIN_SUB, ADMIN_PASSWORD, ADMIN_SEED, "admin"),
      ]);
    await db.insert(workspaces).values({ id: "bank", name: "Test Bank" });
    await db.insert(operatorMemberships).values([
      { workspaceId: "bank", sub: OPERATOR_SUB, roles: ["operator"] },
      { workspaceId: "bank", sub: ADMIN_SUB, roles: ["admin"] },
    ]);
  });
}

/** A second admin in the register this run created. Only the role-change journey needs one. */
export async function seedSecondAdmin(): Promise<void> {
  await withRegister(async (db) => {
    await db
      .insert(operatorAccounts)
      .values(seedRow(SECOND_ADMIN_SUB, SECOND_ADMIN_PASSWORD, SECOND_ADMIN_SEED, "admin"));
    await db
      .insert(operatorMemberships)
      .values({ workspaceId: "bank", sub: SECOND_ADMIN_SUB, roles: ["admin"] });
  });
}

export type ProposalRecord = {
  readonly subjectSub: string;
  readonly proposerSub: string;
  readonly state: string;
  readonly approverSub: string | null;
  readonly fromRoles: unknown;
  readonly toRoles: unknown;
};

/** Every proposal the register holds, oldest first, as a reader of the register sees them. */
export async function proposals(): Promise<readonly ProposalRecord[]> {
  return withRegister(async (db) => {
    const rows = await db
      .select({
        subjectSub: roleChangeProposals.subjectSub,
        proposerSub: roleChangeProposals.proposerSub,
        state: roleChangeProposals.state,
        approverSub: roleChangeProposals.approverSub,
        fromRoles: roleChangeProposals.fromRoles,
        toRoles: roleChangeProposals.toRoles,
      })
      .from(roleChangeProposals)
      .orderBy(asc(roleChangeProposals.createdAt), asc(roleChangeProposals.id));
    return rows;
  });
}

/** One account with both factors, wrapped under this run's key and bound to its own address. */
function seedRow(
  sub: string,
  password: string,
  seed: string,
  role: "operator" | "admin",
): typeof operatorAccounts.$inferInsert {
  const hashed = hashPassword(password, CHEAP);
  if (!hashed.ok) {
    throw new Error(hashed.code);
  }
  // The address is additional data of the wrap, so a blob cannot be moved to another account.
  const wrapped = wrapTotpSecret(
    seed,
    Buffer.from(required("MCPSHIELD_OPERATOR_TOTP_KEY"), "hex"),
    sub,
  );
  if (!wrapped.ok) {
    throw new Error(wrapped.code);
  }
  return {
    sub,
    email: sub,
    passwordHash: hashed.encoded,
    totpSecret: wrapped.wrapped,
    roles: [role],
    active: true,
  };
}

/**
 * The chain as a reader of the trail sees it: the event types in the order they were appended,
 * and the verdict of the real verifier over the whole thing. Nothing of the payload comes back —
 * a test that needed a value out of it would be reading what the trail deliberately digests.
 */
export async function auditTrail(workspaceId = "bank"): Promise<{
  readonly types: readonly string[];
  readonly valid: boolean;
}> {
  return withRegister(async (db) => {
    const rows = await db
      .select({ eventType: auditEvents.eventType })
      .from(auditEvents)
      .orderBy(asc(auditEvents.sequenceNumber));
    const report = await verifyAuditChain({ db, timeoutMs: 30_000 });
    return { types: rows.map((row) => row.eventType), valid: report.valid };
  }, workspaceId);
}

export async function dropRegister(): Promise<void> {
  await asAdmin(`DROP DATABASE IF EXISTS "${required("E2E_DATABASE_NAME")}" WITH (FORCE)`);
}

export type RegisterRow = {
  readonly provider: string;
  readonly mfaRequired: boolean;
  readonly hasSeed: boolean;
  readonly passwordHash: string;
  readonly roles: unknown;
  readonly active: boolean;
};

/** One row as the register holds it, with the seed reduced to its presence. */
export async function registerRow(sub: string): Promise<RegisterRow | undefined> {
  return withRegister(async (db) => {
    const rows = await db
      .select({
        provider: operatorAccounts.provider,
        mfaRequired: operatorAccounts.mfaRequired,
        totpSecret: operatorAccounts.totpSecret,
        passwordHash: operatorAccounts.passwordHash,
        roles: operatorAccounts.roles,
        active: operatorAccounts.active,
      })
      .from(operatorAccounts)
      .where(eq(operatorAccounts.sub, sub));
    const row = rows[0];
    if (row === undefined) {
      return undefined;
    }
    return {
      provider: row.provider,
      mfaRequired: row.mfaRequired,
      hasSeed: row.totpSecret !== null,
      passwordHash: row.passwordHash,
      roles: row.roles,
      active: row.active,
    };
  });
}

export async function memberRow(sub: string) {
  return withRegister(async (db) => {
    const [member] = await db
      .select({ roles: operatorMemberships.roles, active: operatorMemberships.active })
      .from(operatorMemberships)
      .where(and(eq(operatorMemberships.workspaceId, "bank"), eq(operatorMemberships.sub, sub)));
    return member;
  });
}

export async function grantSecondWorkspace(sub: string) {
  return withRegister(async (db) => {
    await db.insert(workspaces).values({ id: "second", name: "Second company" });
    await db
      .insert(operatorMemberships)
      .values({ workspaceId: "second", sub, roles: ["reviewer"] });
  });
}

/** A company the bank register does not know: the orchestrator can only defer it to a person. */
export const DEFERRED_APPLICATION = "app_e2eDeferredAAAAAAAAAAA";
/** Kaspi's BIN and a name the sanctions snapshot does not hold: the policy approves it. */
export const APPROVABLE_APPLICATION = "app_e2eApprovableAAAAAAAAA";

/**
 * Two applications waiting in `collecting`, inserted as the owner the way a submission path will.
 * `expires_at` is whole milliseconds, which the CHECK of 0009 asks for.
 */
export async function seedApplications(): Promise<void> {
  const expiresAt = new Date(Math.floor(Date.now() / 1000) * 1000 + 7 * 86_400_000);
  await withRegister(async (db) => {
    await db.insert(tenantApplications).values([
      {
        id: DEFERRED_APPLICATION,
        applicantSub: "founder@unknown-co.example",
        orgLegalName: "Unknown Trading LLP",
        orgCountry: "KZ",
        orgIdentifierType: "kz_bin",
        orgIdentifierValue: "123456789012",
        requestedWorkspaceSlug: "unknown-trading",
        state: "collecting",
        expiresAt,
      },
      {
        id: APPROVABLE_APPLICATION,
        applicantSub: "it@kaspi-e2e.example",
        orgLegalName: "Kaspi Bank",
        orgCountry: "KZ",
        orgIdentifierType: "kz_bin",
        orgIdentifierValue: "971240001315",
        requestedWorkspaceSlug: "kaspi-e2e",
        state: "collecting",
        expiresAt,
      },
    ]);
  });
}

export async function applicationRow(id: string) {
  return withRegister(async (db) => {
    const [row] = await db
      .select({
        state: tenantApplications.state,
        decisionOutcome: tenantApplications.decisionOutcome,
        decidedAt: tenantApplications.decidedAt,
      })
      .from(tenantApplications)
      .where(eq(tenantApplications.id, id));
    return row;
  });
}

export async function applicationSignals(id: string) {
  return withRegister(async (db) =>
    db
      .select({
        kind: tenantApplicationSignals.signalKind,
        outcome: tenantApplicationSignals.outcome,
      })
      .from(tenantApplicationSignals)
      .where(eq(tenantApplicationSignals.applicationId, id))
      .orderBy(asc(tenantApplicationSignals.signalKind)),
  );
}

/** Two applications asking for the same slug, both approved by hand: only one can become it. */
export const PROVISIONABLE_APPLICATION = "app_e2eProvisionAAAAAAAAAA";
export const SAME_SLUG_APPLICATION = "app_e2eSameSlugAAAAAAAAAAA";
export const PROVISIONED_SLUG = "steppe-logistics";

/**
 * Two applications already decided `manual_approve`, inserted as the owner the way a decision
 * would leave them. Separate from `seedApplications` so the admissions journey keeps the two rows
 * it counts.
 */
export async function seedDecidedApplications(): Promise<void> {
  const now = Math.floor(Date.now() / 1000) * 1000;
  const decided = {
    applicantSub: "founder@steppe-logistics.example",
    orgCountry: "KZ",
    orgIdentifierType: "kz_bin",
    requestedWorkspaceSlug: PROVISIONED_SLUG,
    state: "decided",
    decisionOutcome: "manual_approve",
    decidedAt: new Date(now),
    expiresAt: new Date(now + 7 * 86_400_000),
  } as const;
  await withRegister(async (db) => {
    await db.insert(tenantApplications).values([
      {
        ...decided,
        id: PROVISIONABLE_APPLICATION,
        orgLegalName: "Steppe Logistics LLP",
        orgIdentifierValue: "210440012345",
      },
      {
        ...decided,
        id: SAME_SLUG_APPLICATION,
        applicantSub: "founder@steppe-logistics-two.example",
        orgLegalName: "Steppe Logistics Two LLP",
        orgIdentifierValue: "210440054321",
      },
    ]);
  });
}

/**
 * The `evorra_admission` handle on the run's register, the role the provisioning writer is given
 * in production. The caller closes it.
 */
export function admissionHandle(): { readonly db: Database; close(): Promise<void> } {
  const handle = createDatabase(required("E2E_DATABASE_URL"));
  return { db: handle.admission, close: () => handle.close() };
}

/** The platform chain as `evorra_admission` sees it: event types in order and the verdict. */
export async function platformTrail(): Promise<{
  readonly types: readonly string[];
  readonly valid: boolean;
}> {
  const handle = admissionHandle();
  try {
    const rows = await handle.db
      .select({ eventType: auditEvents.eventType })
      .from(auditEvents)
      .orderBy(asc(auditEvents.sequenceNumber));
    const report = await verifyAuditChain({ db: handle.db, timeoutMs: 30_000 });
    return { types: rows.map((row) => row.eventType), valid: report.valid };
  } finally {
    await handle.close();
  }
}

export async function provisionedRow(id: string) {
  return withRegister(async (db) => {
    const [row] = await db
      .select({
        state: tenantApplications.state,
        provisionedWorkspaceId: tenantApplications.provisionedWorkspaceId,
      })
      .from(tenantApplications)
      .where(eq(tenantApplications.id, id));
    return row;
  });
}

export async function workspaceRow(id: string) {
  return withRegister(async (db) => {
    const [row] = await db
      .select({ name: workspaces.name, status: workspaces.status })
      .from(workspaces)
      .where(eq(workspaces.id, id));
    return row;
  });
}

/** Approved by the policy, its workspace never created: a run that crashed between the two. */
export const STRAGGLER_APPLICATION = "app_e2eStragglerAAAAAAAAAA";
export const STRAGGLER_SLUG = "halyk-straggler";
/** Approved by the policy, asking for a slug another tenant already holds. */
export const STRAGGLER_TAKEN_APPLICATION = "app_e2eStragglerTakenAAAAA";

/**
 * Two applications already decided `auto_approve` with no workspace, inserted as the owner the way
 * an orchestrator run would leave them if the provisioning after it never landed. The second asks
 * for `PROVISIONED_SLUG`, which the hand-approved journey takes first.
 */
export async function seedAutoDecidedApplications(): Promise<void> {
  const now = Math.floor(Date.now() / 1000) * 1000;
  const decided = {
    orgCountry: "KZ",
    orgIdentifierType: "kz_bin",
    state: "decided",
    decisionOutcome: "auto_approve",
    decidedAt: new Date(now),
    expiresAt: new Date(now + 7 * 86_400_000),
  } as const;
  await withRegister(async (db) => {
    await db.insert(tenantApplications).values([
      {
        ...decided,
        id: STRAGGLER_APPLICATION,
        applicantSub: "it@halyk-straggler.example",
        orgLegalName: "Halyk Straggler JSC",
        orgIdentifierValue: "940140000385",
        requestedWorkspaceSlug: STRAGGLER_SLUG,
      },
      {
        ...decided,
        id: STRAGGLER_TAKEN_APPLICATION,
        applicantSub: "it@steppe-again.example",
        orgLegalName: "Steppe Again LLP",
        orgIdentifierValue: "210440099999",
        requestedWorkspaceSlug: PROVISIONED_SLUG,
      },
    ]);
  });
}

/** Who signed each `tenant_provisioned` entry of the platform chain, in chain order. */
export async function platformActors(): Promise<readonly string[]> {
  const handle = admissionHandle();
  try {
    const rows = await handle.db
      .select({ payload: sql<string>`${auditEvents.payload}::text` })
      .from(auditEvents)
      .where(eq(auditEvents.eventType, "tenant_provisioned"))
      .orderBy(asc(auditEvents.sequenceNumber));
    return rows.map((row) => {
      const payload: unknown = JSON.parse(row.payload);
      const actor: unknown =
        typeof payload === "object" && payload !== null
          ? Reflect.get(payload, "operatorSub")
          : undefined;
      return typeof actor === "string" ? actor : "[unreadable]";
    });
  } finally {
    await handle.close();
  }
}

/** Every application one address has made, oldest first, as the register holds it. */
export async function applicationsOf(applicantSub: string) {
  return withRegister(async (db) =>
    db
      .select({
        id: tenantApplications.id,
        applicantSub: tenantApplications.applicantSub,
        orgLegalName: tenantApplications.orgLegalName,
        orgCountry: tenantApplications.orgCountry,
        orgIdentifierType: tenantApplications.orgIdentifierType,
        orgIdentifierValue: tenantApplications.orgIdentifierValue,
        requestedWorkspaceSlug: tenantApplications.requestedWorkspaceSlug,
        state: tenantApplications.state,
        decisionOutcome: tenantApplications.decisionOutcome,
        createdAt: tenantApplications.createdAt,
        expiresAt: tenantApplications.expiresAt,
      })
      .from(tenantApplications)
      .where(eq(tenantApplications.applicantSub, applicantSub))
      .orderBy(asc(tenantApplications.createdAt)),
  );
}

/** How many applications the register holds in all. */
export async function applicationCount(): Promise<number> {
  return withRegister(async (db) => {
    const result = await db.execute(sql`select count(*)::int as n from tenant_applications`);
    const n: unknown = result.rows[0]?.["n"];
    return typeof n === "number" ? n : -1;
  });
}

/**
 * One statement run as `evorra_intake` (0016), the role the public form writes through: `"ok"`
 * if it went through, otherwise the SQLSTATE it was refused with.
 */
export async function asIntake(statement: string): Promise<string> {
  return asRole("intake", statement);
}

/**
 * One statement run as `evorra_status` (0018), the role the public status page reads through:
 * `"ok"` if it went through, otherwise the SQLSTATE it was refused with.
 */
export async function asStatus(statement: string): Promise<string> {
  return asRole("status", statement);
}

/**
 * One statement run as `evorra_founder` (0020), the role the founder seat runs through: `"ok"` if
 * it went through, otherwise the SQLSTATE it was refused with.
 */
export async function asFounder(statement: string): Promise<string> {
  return asRole("founder", statement);
}

/** The rows a statement returns as `evorra_founder`, counted; the seat function's answer. */
export async function founderRowCount(statement: string): Promise<number> {
  const handle = createDatabase(required("E2E_DATABASE_URL"));
  try {
    return await handle.founder.transaction(async (tx) => {
      const result = await tx.execute(sql.raw(statement));
      return result.rows.length;
    });
  } finally {
    await handle.close();
  }
}

/** One operator membership of one workspace, as the owner sees it. */
export async function workspaceMember(workspaceId: string, sub: string) {
  return withRegister(async (db) => {
    const [member] = await db
      .select({ roles: operatorMemberships.roles, active: operatorMemberships.active })
      .from(operatorMemberships)
      .where(
        and(eq(operatorMemberships.workspaceId, workspaceId), eq(operatorMemberships.sub, sub)),
      );
    return member;
  });
}

/** How many members of either kind a workspace has, and how many policy versions. */
export async function workspaceCounts(workspaceId: string): Promise<{
  readonly operators: number;
  readonly members: number;
  readonly policies: number;
}> {
  return withRegister(async (db) => {
    const result = await db.execute(sql`
      select
        (select count(*)::int from operator_memberships where workspace_id = ${workspaceId}) as operators,
        (select count(*)::int from memberships where workspace_id = ${workspaceId}) as members,
        (select count(*)::int from policy_versions where workspace_id = ${workspaceId}) as policies
    `);
    const row = result.rows[0] ?? {};
    const count = (key: string): number => {
      const value: unknown = row[key];
      return typeof value === "number" ? value : -1;
    };
    return {
      operators: count("operators"),
      members: count("members"),
      policies: count("policies"),
    };
  });
}

async function asRole(role: "intake" | "status" | "founder", statement: string): Promise<string> {
  const handle = createDatabase(required("E2E_DATABASE_URL"));
  try {
    await handle[role].transaction(async (tx) => {
      await tx.execute(sql.raw(statement));
    });
    return "ok";
  } catch (error) {
    for (let current: unknown = error, depth = 0; depth < 4; depth += 1) {
      if (typeof current !== "object" || current === null) break;
      const code: unknown = Object.getOwnPropertyDescriptor(current, "code")?.value;
      if (typeof code === "string") return code;
      current = Object.getOwnPropertyDescriptor(current, "cause")?.value;
    }
    return "unknown";
  } finally {
    await handle.close();
  }
}
