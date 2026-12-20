import { readdirSync, readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

import { describe, expect, it } from "vitest";

import { createDatabase } from "./client";

/**
 * Migration 0020: the founder seat.
 *
 * The role is pinned by what it is *not* granted as much as by what it is: a table grant here would
 * turn a public status link into a read of the register or the operator accounts. The live
 * behaviour (the functions answer, the seat is single-use, the role reads no table) is proven
 * against a real PostgreSQL by the control-plane's hosted-db suite.
 */

const MIGRATIONS = fileURLToPath(new URL("../migrations/", import.meta.url));
const SQL = readFileSync(`${MIGRATIONS}0020_founder_seat.sql`, "utf8");

/** The statements, with comments removed, so prose cannot satisfy or break an assertion. */
const STATEMENTS = SQL.split("\n")
  .filter((line) => !line.trimStart().startsWith("--"))
  .join("\n");

const SIGNATURES =
  "evorra_founder_candidate(text), evorra_seat_founder(text, text, bytea, timestamptz)";

/** The body of one function, between its dollar quotes. */
function body(tag: string): string {
  const match = new RegExp(`AS \\$${tag}\\$([\\s\\S]*?)\\$${tag}\\$;`).exec(STATEMENTS);
  return match?.[1] ?? "";
}

describe("0020_founder_seat", () => {
  it("creates an unprivileged role and refuses to continue if it is not one", () => {
    expect(STATEMENTS).toContain("CREATE ROLE evorra_founder NOLOGIN NOINHERIT;");
    expect(STATEMENTS).toMatch(
      /rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb OR rolreplication OR rolcanlogin OR rolinherit/,
    );
    expect(STATEMENTS).toContain("pg_auth_members WHERE member = 'evorra_founder'::regrole");
    expect(STATEMENTS).toContain("GRANT evorra_founder TO %I WITH SET TRUE, INHERIT FALSE");
  });

  it("grants schema usage and two EXECUTEs, and no table at all", () => {
    const grants = STATEMENTS.match(/^GRANT [^;]+;$/gm) ?? [];
    expect(grants).toEqual([
      "GRANT USAGE ON SCHEMA public TO evorra_founder;",
      `GRANT EXECUTE ON FUNCTION ${SIGNATURES} TO evorra_founder;`,
    ]);
    expect(STATEMENTS).toContain(`REVOKE ALL ON FUNCTION ${SIGNATURES} FROM PUBLIC;`);
    expect(STATEMENTS).not.toMatch(/\bCREATE POLICY\b|\bALTER TABLE\b/);
  });

  it("declares both functions SECURITY DEFINER with a fixed search_path", () => {
    const headers = STATEMENTS.match(/LANGUAGE [^\n]+/g) ?? [];
    expect(headers).toEqual([
      "LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, public",
      "LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, public",
    ]);
  });

  it("opens the seat only for an approved, provisioned, active and empty workspace", () => {
    for (const fn of [body("candidate"), body("seat")]) {
      expect(fn).toContain("a.state = 'provisioned'");
      expect(fn).toContain("a.decision_outcome IN ('auto_approve', 'manual_approve')");
      expect(fn).toMatch(/w\.status = 'active'/);
      expect(fn).toMatch(/public\.operator_memberships m WHERE m\.workspace_id =/);
      expect(fn).toMatch(/public\.memberships m WHERE m\.workspace_id =/);
    }
  });

  it("locks, keeps the window inside the lock, refuses an existing account, and grants admin", () => {
    const seat = body("seat");
    expect(seat).toContain("a.decided_at > p_decided_after");
    expect(seat.match(/FOR UPDATE;/g)).toHaveLength(2);
    expect(seat).toContain("RAISE EXCEPTION 'founder_account_exists' USING ERRCODE = 'EV001';");
    expect(seat).toContain(`'password', true, '["reviewer"]'::jsonb, true`);
    expect(seat).toContain(`VALUES (v_workspace, v_sub, '["admin"]'::jsonb);`);
    expect(seat).toContain("VALUES (v_workspace, v_sub, 'owner');");
    // Account, then operator membership, then membership: the FKs need that order.
    expect(seat.indexOf("public.operator_accounts\n")).toBeLessThan(
      seat.indexOf("INSERT INTO public.operator_memberships"),
    );
    expect(seat).not.toMatch(/\bUPDATE public\.|\bDELETE\b/);
  });

  it("is the newest migration, the next in the journal, and names none before it", () => {
    const files = readdirSync(MIGRATIONS).filter((name) => name.endsWith(".sql"));
    expect(files.sort().at(-1)).toBe("0020_founder_seat.sql");
    expect(files.sort()[20]).toBe("0020_founder_seat.sql");
    expect(STATEMENTS).not.toMatch(/\b00(0\d|1\d)_/);
    const journal = JSON.parse(readFileSync(`${MIGRATIONS}meta/_journal.json`, "utf8")) as {
      entries: { idx: number; tag: string }[];
    };
    expect(journal.entries.at(-1)).toMatchObject({ idx: 20, tag: "0020_founder_seat" });
  });
});

describe("createDatabase().founder", () => {
  it("is a handle of its own, distinct from every other one", async () => {
    const handle = createDatabase("postgres://user:placeholder@127.0.0.1:5432/db");
    for (const other of [
      handle.db,
      handle.identity,
      handle.admission,
      handle.intake,
      handle.status,
    ]) {
      expect(handle.founder).not.toBe(other);
    }
    expect(readFileSync(fileURLToPath(new URL("./client.ts", import.meta.url)), "utf8")).toContain(
      'founder: scopedDatabase(pool, platform, "SET LOCAL ROLE evorra_founder")',
    );
    await handle.close();
  });
});
