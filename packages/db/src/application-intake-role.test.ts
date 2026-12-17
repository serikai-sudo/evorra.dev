import { readdirSync, readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

import { describe, expect, it } from "vitest";

import { createDatabase } from "./client";

/**
 * Migration 0016 and the handle that uses it.
 *
 * The role is the only thing standing between a public form and the register, so the test pins
 * the exact grants rather than their presence: a grant that quietly widened — SELECT, so the form
 * could read other companies' applications; INSERT on `decision_outcome`, so it could write a
 * decided row — would still let every positive test pass. The live behaviour is proven against a
 * real PostgreSQL by the control-plane's hosted-db suite, which writes through it.
 */

const MIGRATIONS = fileURLToPath(new URL("../migrations/", import.meta.url));
const SQL = readFileSync(`${MIGRATIONS}0016_application_intake.sql`, "utf8");

/** The statements, with comments removed, so prose cannot satisfy or break an assertion. */
const STATEMENTS = SQL.split("\n")
  .filter((line) => !line.trimStart().startsWith("--"))
  .join("\n");

const GRANTED_COLUMNS = [
  "id",
  "applicant_sub",
  "org_legal_name",
  "org_country",
  "org_identifier_type",
  "org_identifier_value",
  "requested_workspace_slug",
  "state",
  "created_at",
  "expires_at",
];

describe("0016_application_intake", () => {
  it("creates an unprivileged role and refuses to continue if it is not one", () => {
    expect(STATEMENTS).toContain("CREATE ROLE evorra_intake NOLOGIN NOINHERIT;");
    expect(STATEMENTS).toMatch(
      /rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb OR rolreplication OR rolcanlogin OR rolinherit/,
    );
    expect(STATEMENTS).toContain("pg_auth_members WHERE member = 'evorra_intake'::regrole");
    expect(STATEMENTS).toContain(
      "RAISE EXCEPTION 'evorra_intake must be an unprivileged application role'",
    );
    expect(STATEMENTS).toContain("GRANT evorra_intake TO %I WITH SET TRUE, INHERIT FALSE");
  });

  it("grants exactly these privileges and no others", () => {
    const grants = STATEMENTS.match(/^GRANT [^;]+;$/gm) ?? [];
    expect(grants).toEqual([
      "GRANT USAGE ON SCHEMA public TO evorra_intake;",
      `GRANT INSERT (${GRANTED_COLUMNS.join(", ")}) ON tenant_applications TO evorra_intake;`,
    ]);
  });

  it("inserts the ten columns of an undecided application and nothing that decides one", () => {
    const insert = /GRANT INSERT \(([^)]+)\) ON tenant_applications/.exec(STATEMENTS)?.[1];
    expect(insert?.split(", ")).toEqual(GRANTED_COLUMNS);
    expect(STATEMENTS).not.toMatch(/decision_outcome|decided_at|provisioned_workspace_id/);
  });

  it("can neither read, rewrite nor remove an application", () => {
    expect(STATEMENTS).not.toMatch(
      /GRANT[^;]*\b(SELECT|UPDATE|DELETE|TRUNCATE|REFERENCES|TRIGGER)\b/,
    );
    expect(STATEMENTS).not.toMatch(/\bALL PRIVILEGES\b|\bCREATE POLICY\b|\bALTER TABLE\b/);
    expect(STATEMENTS).not.toMatch(/BYPASSRLS|SUPERUSER|\bLOGIN\b(?! *NOINHERIT)/);
  });

  it("touches no table but the register", () => {
    const tables = new Set(
      [...STATEMENTS.matchAll(/\bON (?:SCHEMA )?([a-z_]+)/g)].map((match) => match[1]),
    );
    expect([...tables].sort()).toEqual(["public", "tenant_applications"]);
  });

  it("is the newest migration, and the ones before it are not named", () => {
    const files = readdirSync(MIGRATIONS).filter((name) => name.endsWith(".sql"));
    expect(files.sort().at(-1)).toBe("0016_application_intake.sql");
    expect(STATEMENTS).not.toMatch(/\b00(0\d|1[0-5])_/);
    const journal = JSON.parse(readFileSync(`${MIGRATIONS}meta/_journal.json`, "utf8")) as {
      entries: { idx: number; tag: string }[];
    };
    expect(journal.entries.at(-1)).toMatchObject({ idx: 16, tag: "0016_application_intake" });
  });
});

describe("createDatabase().intake", () => {
  it("is a handle of its own, distinct from every other one", async () => {
    const handle = createDatabase("postgres://user:placeholder@127.0.0.1:5432/db");
    expect(handle.intake).not.toBe(handle.db);
    expect(handle.intake).not.toBe(handle.identity);
    expect(handle.intake).not.toBe(handle.admission);
    expect(readFileSync(fileURLToPath(new URL("./client.ts", import.meta.url)), "utf8")).toContain(
      'intake: scopedDatabase(pool, platform, "SET LOCAL ROLE evorra_intake")',
    );
    await handle.close();
  });
});
