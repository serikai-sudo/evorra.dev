import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

import { describe, expect, it } from "vitest";

/**
 * Migration 0015: `tenant_provisioned` in the audit CHECKs, and what `evorra_admission` gains to
 * provision a workspace and record it in the platform chain.
 *
 * Pinned as text, like 0014: a grant that quietly widened — a column-level INSERT that left
 * `status` to the caller, a policy that let the role read a tenant's chain — would still let every
 * positive test pass. The live behaviour is proven against PostgreSQL by the audit integration
 * suite and the control-plane's hosted-db suite.
 */

const SQL = readFileSync(
  fileURLToPath(new URL("../migrations/0015_tenant_provisioning.sql", import.meta.url)),
  "utf8",
);

/** The statements, with comments removed, so prose cannot satisfy or break an assertion. */
const STATEMENTS = SQL.split("\n")
  .filter((line) => !line.trimStart().startsWith("--"))
  .join("\n");

function checkBody(name: string): string {
  const start = STATEMENTS.indexOf(`ADD CONSTRAINT "${name}" CHECK`);
  expect(start).toBeGreaterThanOrEqual(0);
  return STATEMENTS.slice(start, STATEMENTS.indexOf(";", start));
}

describe("0015_tenant_provisioning", () => {
  it("admits tenant_provisioned among the known event types", () => {
    const known = checkBody("audit_events_event_type_known");
    expect(known).toContain("'tenant_provisioned'");
    expect(known.match(/'[a-z_]+'/g)).toHaveLength(13);
  });

  it("makes tenant_provisioned an operator kind, written with no tool name", () => {
    const presence = checkBody("audit_events_tool_name_presence");
    expect(presence).toContain("'tenant_provisioned'");
    expect(presence.match(/'[a-z_]+'/g)).toHaveLength(9);
    expect(presence).toMatch(/= \("audit_events"\."tool_name" IS NULL\)/);
  });

  it("grants exactly these privileges, the workspace INSERT table-level", () => {
    const grants = STATEMENTS.match(/^GRANT [^;]+;$/gm) ?? [];
    expect(grants).toEqual([
      "GRANT SELECT, INSERT ON workspaces TO evorra_admission;",
      "GRANT UPDATE (provisioned_workspace_id) ON tenant_applications TO evorra_admission;",
      "GRANT SELECT, INSERT ON audit_events TO evorra_admission;",
      "GRANT UPDATE ON audit_chain_lock TO evorra_admission;",
    ]);
    expect(STATEMENTS).not.toMatch(/INSERT \([^)]*\) ON workspaces/);
  });

  it("confines the role to the platform chain", () => {
    const policies = STATEMENTS.match(/^CREATE POLICY [^;]+;$/gm) ?? [];
    expect(policies).toEqual([
      "CREATE POLICY admission_provisioner ON workspaces FOR INSERT TO evorra_admission WITH CHECK (true);",
      "CREATE POLICY admission_workspace_reader ON workspaces FOR SELECT TO evorra_admission USING (true);",
      "CREATE POLICY admission_platform_chain_read ON audit_events FOR SELECT TO evorra_admission USING (workspace_id IS NULL);",
      "CREATE POLICY admission_platform_chain_write ON audit_events FOR INSERT TO evorra_admission WITH CHECK (workspace_id IS NULL);",
    ]);
  });

  it("widens nothing else", () => {
    expect(STATEMENTS).not.toMatch(/operator_accounts|password_hash|totp_secret/);
    expect(STATEMENTS).not.toMatch(/\bDELETE\b|\bTRUNCATE\b|\bALL PRIVILEGES\b/);
    expect(STATEMENTS).not.toMatch(/BYPASSRLS|SUPERUSER|CREATE ROLE|DISABLE/);
    expect(STATEMENTS).not.toMatch(/UPDATE[^;]*ON (audit_events|workspaces)\b/);
  });
});
