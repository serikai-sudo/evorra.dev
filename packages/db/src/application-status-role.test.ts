import { readdirSync, readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

import { describe, expect, it } from "vitest";

import { createDatabase } from "./client";

/**
 * Migration 0018 and the handle that uses it.
 *
 * The role reads the register for a public page, so the test pins the exact grant rather than its
 * presence: SELECT on `applicant_sub` or the registration number would let every positive test
 * pass while the page could show whose application it is and what it was screened on. The live
 * behaviour is proven against a real PostgreSQL by the control-plane's hosted-db suite, which reads
 * through it and probes what it is refused.
 */

const MIGRATIONS = fileURLToPath(new URL("../migrations/", import.meta.url));
const SQL = readFileSync(`${MIGRATIONS}0018_application_status.sql`, "utf8");

/** The statements, with comments removed, so prose cannot satisfy or break an assertion. */
const STATEMENTS = SQL.split("\n")
  .filter((line) => !line.trimStart().startsWith("--"))
  .join("\n");

const GRANTED_COLUMNS = [
  "id",
  "state",
  "decision_outcome",
  "provisioned_workspace_id",
  "requested_workspace_slug",
  "org_legal_name",
  "created_at",
  "decided_at",
];

/** Every column of `tenant_applications` the page has no business reading. */
const WITHHELD_COLUMNS = [
  "applicant_sub",
  "org_country",
  "org_identifier_type",
  "org_identifier_value",
  "expires_at",
];

describe("0018_application_status", () => {
  it("creates an unprivileged role and refuses to continue if it is not one", () => {
    expect(STATEMENTS).toContain("CREATE ROLE evorra_status NOLOGIN NOINHERIT;");
    expect(STATEMENTS).toMatch(
      /rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb OR rolreplication OR rolcanlogin OR rolinherit/,
    );
    expect(STATEMENTS).toContain("pg_auth_members WHERE member = 'evorra_status'::regrole");
    expect(STATEMENTS).toContain(
      "RAISE EXCEPTION 'evorra_status must be an unprivileged application role'",
    );
    expect(STATEMENTS).toContain("GRANT evorra_status TO %I WITH SET TRUE, INHERIT FALSE");
  });

  it("grants exactly these privileges and no others", () => {
    const grants = STATEMENTS.match(/^GRANT [^;]+;$/gm) ?? [];
    expect(grants).toEqual([
      "GRANT USAGE ON SCHEMA public TO evorra_status;",
      `GRANT SELECT (${GRANTED_COLUMNS.join(", ")}) ON tenant_applications TO evorra_status;`,
    ]);
  });

  it("reads the eight columns a status shows, and none that say whose application it is", () => {
    const select = /GRANT SELECT \(([^)]+)\)/.exec(STATEMENTS)?.[1];
    expect(select?.split(", ")).toEqual(GRANTED_COLUMNS);
    for (const column of WITHHELD_COLUMNS) {
      expect(select?.split(", ")).not.toContain(column);
    }
  });

  it("can neither write, rewrite nor remove anything", () => {
    expect(STATEMENTS).not.toMatch(/\b(INSERT|UPDATE|DELETE|TRUNCATE|REFERENCES|TRIGGER)\b/);
    expect(STATEMENTS).not.toMatch(/\bALL\b/);
    expect(STATEMENTS).not.toMatch(/\bCREATE POLICY\b|\bALTER TABLE\b|\bREVOKE\b/);
  });

  it("touches no table but the register", () => {
    const tables = new Set(
      [...STATEMENTS.matchAll(/\bON (?:SCHEMA )?([a-z_]+)/g)].map((match) => match[1]),
    );
    expect([...tables].sort()).toEqual(["public", "tenant_applications"]);
  });

  it("is the newest migration, and the ones before it are not named", () => {
    const files = readdirSync(MIGRATIONS).filter((name) => name.endsWith(".sql"));
    expect(files.sort().at(-1)).toBe("0018_application_status.sql");
    expect(files.sort()[18]).toBe("0018_application_status.sql");
    expect(STATEMENTS).not.toMatch(/\b00(0\d|1[0-7])_/);
    const journal = JSON.parse(readFileSync(`${MIGRATIONS}meta/_journal.json`, "utf8")) as {
      entries: { idx: number; tag: string }[];
    };
    expect(journal.entries.at(-1)).toMatchObject({ idx: 18, tag: "0018_application_status" });
  });
});

describe("createDatabase().status", () => {
  it("is a handle of its own, distinct from every other one", async () => {
    const handle = createDatabase("postgres://user:placeholder@127.0.0.1:5432/db");
    for (const other of [handle.db, handle.identity, handle.admission, handle.intake]) {
      expect(handle.status).not.toBe(other);
    }
    expect(readFileSync(fileURLToPath(new URL("./client.ts", import.meta.url)), "utf8")).toContain(
      'status: scopedDatabase(pool, platform, "SET LOCAL ROLE evorra_status")',
    );
    await handle.close();
  });
});
