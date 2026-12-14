import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

import { describe, expect, it } from "vitest";

import { createDatabase } from "./client";

/**
 * Migration 0014 and the handle that uses it.
 *
 * The role is a privilege boundary, so the test pins the exact grants rather than their presence:
 * a grant that quietly widened — UPDATE on `provisioned_workspace_id`, UPDATE on a signal, the
 * password hash of an account — would still let every positive test pass. The live behaviour is
 * proven against a real PostgreSQL by the control-plane's hosted-db suite, which runs through it.
 */

const SQL = readFileSync(
  fileURLToPath(new URL("../migrations/0014_admission_role.sql", import.meta.url)),
  "utf8",
);

/** The statements, with comments removed, so prose cannot satisfy or break an assertion. */
const STATEMENTS = SQL.split("\n")
  .filter((line) => !line.trimStart().startsWith("--"))
  .join("\n");

describe("0014_admission_role", () => {
  it("creates an unprivileged role and refuses to continue if it is not one", () => {
    expect(STATEMENTS).toContain("CREATE ROLE evorra_admission NOLOGIN NOINHERIT;");
    expect(STATEMENTS).toMatch(
      /rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb OR rolreplication OR rolcanlogin OR rolinherit/,
    );
    expect(STATEMENTS).toContain(
      "RAISE EXCEPTION 'evorra_admission must be an unprivileged application role'",
    );
    expect(STATEMENTS).toContain("GRANT evorra_admission TO %I WITH SET TRUE, INHERIT FALSE");
  });

  it("grants exactly these privileges and no others", () => {
    const grants = STATEMENTS.match(/^GRANT [^;]+;$/gm) ?? [];
    expect(grants).toEqual([
      "GRANT USAGE ON SCHEMA public TO evorra_admission;",
      "GRANT SELECT, UPDATE (state, decision_outcome, decided_at) ON tenant_applications TO evorra_admission;",
      "GRANT SELECT, INSERT ON tenant_application_signals TO evorra_admission;",
      "GRANT SELECT (sub, active, mfa_required, roles) ON operator_accounts TO evorra_admission;",
    ]);
  });

  it("never reaches a provisioned workspace, a secret, or a rewrite of a reading", () => {
    expect(STATEMENTS).not.toMatch(/provisioned_workspace_id/);
    expect(STATEMENTS).not.toMatch(/password_hash|totp_secret/);
    expect(STATEMENTS).not.toMatch(/UPDATE[^;]*ON tenant_application_signals/);
    expect(STATEMENTS).not.toMatch(/\bDELETE\b|\bTRUNCATE\b|\bALL PRIVILEGES\b/);
    expect(STATEMENTS).not.toMatch(/BYPASSRLS|SUPERUSER|\bLOGIN\b(?! *NOINHERIT)/);
  });

  it("lets the role read accounts through row-level security, for SELECT only", () => {
    const policies = STATEMENTS.match(/^CREATE POLICY [^;]+;$/gm) ?? [];
    expect(policies).toEqual([
      "CREATE POLICY admission_reviewer ON operator_accounts FOR SELECT TO evorra_admission USING (true);",
    ]);
  });

  it("touches no table outside the admission register and the account columns", () => {
    const tables = new Set(
      [...STATEMENTS.matchAll(/\bON (?:SCHEMA )?([a-z_]+)/g)].map((match) => match[1]),
    );
    expect([...tables].sort()).toEqual([
      "operator_accounts",
      "public",
      "tenant_application_signals",
      "tenant_applications",
    ]);
  });
});

describe("createDatabase().admission", () => {
  it("is a handle of its own, distinct from the platform, identity and workspace ones", async () => {
    const handle = createDatabase("postgres://user:placeholder@127.0.0.1:5432/db");
    expect(handle.admission).not.toBe(handle.db);
    expect(handle.admission).not.toBe(handle.identity);
    expect(readFileSync(fileURLToPath(new URL("./client.ts", import.meta.url)), "utf8")).toContain(
      'admission: scopedDatabase(pool, platform, "SET LOCAL ROLE evorra_admission")',
    );
    await handle.close();
  });
});
