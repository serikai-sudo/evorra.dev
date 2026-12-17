import { readdirSync, readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

import { describe, expect, it } from "vitest";

/**
 * Migration 0017: the `email_domain` signal kind, its three outcomes, and the CHECK that keeps each
 * kind to its own vocabulary.
 *
 * Pinned as text, like 0014 and 0015. A CHECK that quietly widened — `corporate` accepted for a
 * bank-register lookup, `match` for a domain classification — would let every positive test pass,
 * because the collectors never write such a row. The live refusals are proven against PostgreSQL
 * by the admission integration suite.
 */

const MIGRATIONS = fileURLToPath(new URL("../migrations/", import.meta.url));

const SQL = readFileSync(`${MIGRATIONS}0017_email_domain_signal.sql`, "utf8");

/** The statements, with comments removed, so prose cannot satisfy or break an assertion. */
const STATEMENTS = SQL.split("\n")
  .filter((line) => !line.trimStart().startsWith("--"))
  .join("\n");

function checkBody(name: string): string {
  const start = STATEMENTS.indexOf(`ADD CONSTRAINT "${name}" CHECK`);
  expect(start).toBeGreaterThanOrEqual(0);
  return STATEMENTS.slice(start, STATEMENTS.indexOf(";", start));
}

function quoted(text: string): readonly string[] {
  return text.match(/'[a-z_]+'/g) ?? [];
}

describe("0017_email_domain_signal", () => {
  it("admits email_domain among the six known kinds", () => {
    expect(quoted(checkBody("tenant_application_signals_signal_kind_known"))).toEqual([
      "'kz_bvu_registry'",
      "'ofac_sdn'",
      "'domain_whois'",
      "'email_mx'",
      "'corporate_website'",
      "'email_domain'",
    ]);
  });

  it("admits the three classification outcomes beside the four lookup outcomes", () => {
    expect(quoted(checkBody("tenant_application_signals_outcome_known"))).toEqual([
      "'match'",
      "'no_match'",
      "'inconclusive'",
      "'error'",
      "'corporate'",
      "'free_webmail'",
      "'disposable'",
    ]);
  });

  it("keeps each kind to its own vocabulary", () => {
    const body = checkBody("tenant_application_signals_outcome_matches_kind");
    expect(body).toContain(
      `("tenant_application_signals"."signal_kind" = 'email_domain' and "tenant_application_signals"."outcome" in ('corporate', 'free_webmail', 'disposable', 'inconclusive', 'error'))`,
    );
    expect(body).toContain(
      `("tenant_application_signals"."signal_kind" <> 'email_domain' and "tenant_application_signals"."outcome" in ('match', 'no_match', 'inconclusive', 'error'))`,
    );
    // A lookup outcome never appears on the email_domain side, and a classification never on the
    // other: the two vocabularies share only `inconclusive` and `error`.
    const [emailSide = "", lookupSide = ""] = body.split(" or (");
    expect(emailSide).not.toMatch(/'(match|no_match)'/);
    expect(lookupSide).not.toMatch(/'(corporate|free_webmail|disposable)'/);
  });

  it("touches the signals table's three closed sets and nothing else", () => {
    const statements = STATEMENTS.split("--> statement-breakpoint")
      .map((statement) => statement.trim())
      .filter((statement) => statement !== "");
    expect(statements).toHaveLength(5);
    for (const statement of statements) {
      expect(statement).toMatch(/^ALTER TABLE "tenant_application_signals" (DROP|ADD) CONSTRAINT /);
    }
    expect(STATEMENTS).not.toMatch(/\bGRANT\b|\bREVOKE\b|\bPOLICY\b|\bCREATE\b/);
  });

  it("is the newest migration, the next in the journal", () => {
    const files = readdirSync(MIGRATIONS).filter((name) => name.endsWith(".sql"));
    expect(files.sort().at(-1)).toBe("0017_email_domain_signal.sql");
    const journal = JSON.parse(readFileSync(`${MIGRATIONS}meta/_journal.json`, "utf8")) as {
      entries: { idx: number; tag: string }[];
    };
    expect(journal.entries.at(-1)).toMatchObject({ idx: 17, tag: "0017_email_domain_signal" });
  });
});
