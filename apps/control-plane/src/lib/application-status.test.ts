import { readFileSync } from "node:fs";
import { generateKeyPairSync } from "node:crypto";
import { fileURLToPath } from "node:url";

import { createIdentityKeyPairFromKeys } from "@mcpshield/identity";
import { getTableName, type Table } from "drizzle-orm";
import { describe, expect, it } from "vitest";

import { loadApplicationStatus, type StatusDeps } from "./application-status";
import { mintApplicationStatusToken } from "./application-status-token";
import type { StatusRow } from "./apply-status-view";

/**
 * Reading one application for the status page.
 *
 * The fake database logs what it was asked, so the order is a behavioural pin rather than a
 * comment: no key reads nothing, a bad token reads nothing, a good one reads exactly one row by
 * exactly the id it named, through exactly eight columns. A register that throws is `unavailable`,
 * never an exception.
 */

const APP = "app_7Fk3Rb9xQ2m0Td5Lp8Wq1A";
const DECIDED = new Date("2026-12-17T22:14:00.000Z");

function keys() {
  const pem = generateKeyPairSync("ed25519").privateKey.export({ type: "pkcs8", format: "pem" });
  const pair = createIdentityKeyPairFromKeys({ privateKey: pem.toString() });
  if (!pair.ok) {
    throw new Error(pair.code);
  }
  return pair;
}

const KEYS = keys();

function token(applicationId = APP): string {
  const minted = mintApplicationStatusToken({ applicationId, signer: KEYS.signer });
  if (!minted.ok) {
    throw new Error("not minted");
  }
  return minted.token;
}

type Call = { table: string; columns: readonly string[]; where: number; limit: number | undefined };

function fakeDb(rows: readonly StatusRow[] | Error): {
  readonly db: NonNullable<StatusDeps["db"]>;
  readonly calls: Call[];
} {
  const calls: Call[] = [];
  const db = {
    select: (columns: Record<string, unknown>) => ({
      from: (table: Table) => {
        const call: Call = {
          table: getTableName(table),
          columns: Object.keys(columns),
          where: 0,
          limit: undefined,
        };
        calls.push(call);
        const builder = {
          where: () => {
            call.where += 1;
            return builder;
          },
          limit: (count: number) => {
            call.limit = count;
            return rows instanceof Error ? Promise.reject(rows) : Promise.resolve(rows);
          },
        };
        return builder;
      },
    }),
  } as unknown as NonNullable<StatusDeps["db"]>;
  return { db, calls };
}

function row(overrides: Partial<StatusRow> = {}): StatusRow {
  return {
    id: APP,
    state: "provisioned",
    decisionOutcome: "auto_approve",
    provisionedWorkspaceId: "acme-bank",
    requestedWorkspaceSlug: "acme-bank",
    orgLegalName: "Acme Bank JSC",
    createdAt: new Date("2026-12-17T21:00:00.000Z"),
    decidedAt: DECIDED,
    ...overrides,
  };
}

describe("loadApplicationStatus", () => {
  it("reads nothing without the operator key: no link can be told from a forgery", async () => {
    const fake = fakeDb([row()]);
    const view = await loadApplicationStatus(token(), { verifier: undefined, db: fake.db });
    expect(view).toEqual({ kind: "invalid" });
    expect(fake.calls).toEqual([]);
  });

  it("reads nothing for a token that does not open", async () => {
    const fake = fakeDb([row()]);
    const other = keys();
    const foreign = mintApplicationStatusToken({ applicationId: APP, signer: other.signer });
    for (const bad of ["", "x.y", `${token()}x`, foreign.ok ? foreign.token : ""]) {
      const view = await loadApplicationStatus(bad, { verifier: KEYS.verifier, db: fake.db });
      expect(view).toEqual({ kind: "invalid" });
    }
    expect(fake.calls).toEqual([]);
  });

  it("answers invalid, not an exception, when no database is configured", async () => {
    await expect(
      loadApplicationStatus(token(), { verifier: KEYS.verifier, db: undefined }),
    ).resolves.toEqual({ kind: "invalid" });
  });

  it("reads exactly one row, by the id the token named, through exactly eight columns", async () => {
    const fake = fakeDb([row()]);
    const view = await loadApplicationStatus(token(), { verifier: KEYS.verifier, db: fake.db });
    expect(view).toMatchObject({ kind: "approved_ready", slug: "acme-bank", reference: APP });
    expect(fake.calls).toEqual([
      {
        table: "tenant_applications",
        columns: [
          "id",
          "state",
          "decisionOutcome",
          "provisionedWorkspaceId",
          "requestedWorkspaceSlug",
          "orgLegalName",
          "createdAt",
          "decidedAt",
        ],
        where: 1,
        limit: 1,
      },
    ]);
  });

  it("answers invalid when the token names no row", async () => {
    const fake = fakeDb([]);
    await expect(
      loadApplicationStatus(token(), { verifier: KEYS.verifier, db: fake.db }),
    ).resolves.toEqual({ kind: "invalid" });
  });

  it("answers unavailable when the register throws, and never throws itself", async () => {
    const fake = fakeDb(new Error("permission denied for column applicant_sub"));
    const view = await loadApplicationStatus(token(), { verifier: KEYS.verifier, db: fake.db });
    expect(view).toEqual({ kind: "unavailable" });
    expect(JSON.stringify(view)).not.toContain("applicant_sub");
  });
});

describe("the status path, by its source", () => {
  const read = (path: string): string =>
    readFileSync(fileURLToPath(new URL(path, import.meta.url)), "utf8");
  const loader = read("./application-status.ts");
  const page = read("../app/apply/status/[token]/page.tsx");

  it("opens the token before it touches the register", () => {
    expect(loader.indexOf("openApplicationStatusToken(")).toBeGreaterThan(0);
    expect(loader.indexOf("openApplicationStatusToken(")).toBeLessThan(loader.indexOf(".select("));
  });

  it("reads through the status handle and no other", () => {
    expect(page).toContain("statusDatabase(database.value)");
    for (const source of [loader, page]) {
      expect(source).not.toMatch(/admissionDatabase|sharedDatabase|intakeDatabase/);
    }
  });

  it("never asks for a column outside the grant", () => {
    for (const column of ["applicantSub", "orgIdentifier", "orgCountry", "expiresAt"]) {
      expect(loader).not.toContain(column);
    }
  });

  it("logs nothing and keeps a fallback from streaming a 200 early", () => {
    for (const source of [loader, page]) {
      expect(source).not.toMatch(/console\.|process\.stderr/);
    }
    expect(page).toContain('export const dynamic = "force-dynamic"');
    expect(page).not.toMatch(/<Suspense|from "react".*Suspense/);
  });
});
