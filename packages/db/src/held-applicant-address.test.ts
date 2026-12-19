import { readdirSync, readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

import { describe, expect, it } from "vitest";

/**
 * Migration 0019: one application per address until it is archived.
 *
 * Submission now decides an application at once, so the 0012 index, which released the address as
 * soon as the row left `collecting`, would let an approved company apply for a second workspace and
 * a declined one apply again within the second. Pinned as text: the live refusal is proven by the
 * hosted-db suite, which submits the same address twice after the first was provisioned.
 */

const MIGRATIONS = fileURLToPath(new URL("../migrations/", import.meta.url));

const SQL = readFileSync(`${MIGRATIONS}0019_held_applicant_address.sql`, "utf8");

const STATEMENTS = SQL.split("\n")
  .filter((line) => !line.trimStart().startsWith("--"))
  .join("\n")
  .replaceAll("--> statement-breakpoint", "");

describe("0019_held_applicant_address", () => {
  it("rebuilds the same index over every state but archived, and does nothing else", () => {
    const statements = STATEMENTS.split(";")
      .map((statement) => statement.trim())
      .filter((statement) => statement.length > 0);
    expect(statements).toEqual([
      'DROP INDEX "tenant_applications_active_applicant_key"',
      `CREATE UNIQUE INDEX "tenant_applications_active_applicant_key" ON "tenant_applications" USING btree ("applicant_sub") WHERE "tenant_applications"."state" in ('submitted', 'collecting', 'decided', 'provisioned')`,
    ]);
    expect(STATEMENTS).not.toMatch(/'archived'/u);
  });

  it("keeps the index name the intake writer reads its refusal by", () => {
    const writer = readFileSync(
      fileURLToPath(
        new URL("../../../apps/control-plane/src/lib/application-intake.ts", import.meta.url),
      ),
      "utf8",
    );
    expect(writer).toContain(
      'export const ACTIVE_APPLICANT_INDEX = "tenant_applications_active_applicant_key";',
    );
  });

  it("is the newest migration, the next in the journal", () => {
    const files = readdirSync(MIGRATIONS).filter((name) => name.endsWith(".sql"));
    expect(files.sort().at(-1)).toBe("0019_held_applicant_address.sql");
    expect(files.sort()[19]).toBe("0019_held_applicant_address.sql");
    const journal = JSON.parse(readFileSync(`${MIGRATIONS}meta/_journal.json`, "utf8")) as {
      entries: { idx: number; tag: string }[];
    };
    expect(journal.entries.at(-1)).toMatchObject({ idx: 19, tag: "0019_held_applicant_address" });
  });
});
