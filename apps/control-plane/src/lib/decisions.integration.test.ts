import { aroundAll } from "vitest";
import { inWorkspace } from "./workspace-context";
import { existsSync } from "node:fs";
import { fileURLToPath } from "node:url";

import {
  createOperatorAuditWriter,
  createPostgresAuditSink,
  recordOperatorAction,
  verifyAuditChain,
} from "@mcpshield/audit";
import { createDatabase, operatorAccounts, readDatabaseEnv, type Database } from "@mcpshield/db";
import { sql } from "drizzle-orm";
import { migrate } from "drizzle-orm/node-postgres/migrator";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

import { createBackend, DECISIONS_LIMIT } from "./backend";
import type { DecisionRow } from "./decisions";

/**
 * The decisions loader against a real chain, written by the real sink. Outside the gate:
 *
 *   pnpm --filter @mcpshield/control-plane test:integration
 *
 * Only a real chain shows the things that matter here: that the two index-served reads find the
 * siblings of each call, that an operator action never reads as an agent's call although it shares
 * the chain, that the bound holds, and that reading the chain leaves it verifiable.
 */

const ROOT_ENV_FILE = fileURLToPath(new URL("../../../../.env", import.meta.url));
const MIGRATIONS = fileURLToPath(new URL("../../../../packages/db/migrations", import.meta.url));

const OPERATOR = "aigerim@bank.example";
const AGENT = "credit-bot";
const USER = "u-kaldybek";
const TOOL = "credit-dossier-read";

function serverUrl(): string {
  if (existsSync(ROOT_ENV_FILE)) {
    process.loadEnvFile(ROOT_ENV_FILE);
  }
  return readDatabaseEnv(process.env).DATABASE_URL;
}

async function asAdmin(statement: string): Promise<void> {
  const admin = createDatabase(serverUrl());
  try {
    await admin.db.execute(sql.raw(statement));
  } finally {
    await admin.close();
  }
}

let url: string | undefined;
let name: string | undefined;
let close: (() => Promise<void>) | undefined;
let handle: Database | undefined;

function db(): Database {
  if (handle === undefined) {
    throw new Error("no database");
  }
  return handle;
}

beforeAll(async () => {
  name = `cp_decisions_${String(process.pid)}`;
  await asAdmin(`DROP DATABASE IF EXISTS "${name}" WITH (FORCE)`);
  await asAdmin(`CREATE DATABASE "${name}"`);
  const target = new URL(serverUrl());
  target.pathname = `/${name}`;
  url = target.toString();

  const opened = createDatabase(url);
  handle = opened.forWorkspace("test-workspace");
  close = opened.close;
  await migrate(opened.db, {
    migrationsFolder: MIGRATIONS,
    migrationsSchema: "drizzle",
    migrationsTable: "__drizzle_migrations",
  });
  await opened.db.execute(
    sql`insert into workspaces (id, name) values ('test-workspace', 'Test workspace')`,
  );
  await opened.db.insert(operatorAccounts).values({
    sub: OPERATOR,
    email: OPERATOR,
    passwordHash: "scrypt$16384$8$1$c2FsdA$aGFzaA",
    totpSecret: new Uint8Array(60).fill(1),
    roles: ["operator"],
    active: true,
  });
  await seed(handle);
}, 120_000);

afterAll(async () => {
  await close?.();
  if (name !== undefined) {
    await asAdmin(`DROP DATABASE IF EXISTS "${name}" WITH (FORCE)`);
  }
}, 60_000);

/**
 * A chain with one of each: an allowed call that ran, a refused call, a call whose upstream failed,
 * a call with no outcome yet, and an operator action in between so the loader has to tell them
 * apart. Written through the real sink, so the hashes and the sequence are the real ones.
 */
async function seed(database: Database): Promise<void> {
  const sink = createPostgresAuditSink({ db: database, timeoutMs: 5_000 });
  const at = (offset: number): Date => new Date(Date.UTC(2026, 10, 25, 10, 0, offset));

  await sink.record({
    kind: "authorize",
    requestId: "req-allow",
    toolName: TOOL,
    decision: "allow",
    reasons: ["permit-0001"],
    agentId: AGENT,
    onBehalfOf: USER,
    timestamp: at(1),
  });
  await sink.record({
    kind: "upstream_ok",
    requestId: "req-allow",
    toolName: TOOL,
    timestamp: at(2),
  });

  await recordOperatorAction(createOperatorAuditWriter({ db: database, timeoutMs: 5_000 }), {
    kind: "policy_proposed",
    operatorSub: OPERATOR,
    outcome: "success",
    versionNumber: 1,
    irHash: "a".repeat(32),
    now: () => at(3).getTime(),
  });

  await sink.record({
    kind: "authorize",
    requestId: "req-deny",
    toolName: "journal-close",
    decision: "deny",
    reasons: [],
    code: "unknown_tool",
    agentId: AGENT,
    timestamp: at(4),
  });
  await sink.record({
    kind: "deny_response",
    requestId: "req-deny",
    toolName: "journal-close",
    timestamp: at(5),
  });

  await sink.record({
    kind: "authorize",
    requestId: "req-error",
    toolName: TOOL,
    decision: "allow",
    reasons: ["permit-0001"],
    agentId: AGENT,
    onBehalfOf: USER,
    timestamp: at(6),
  });
  await sink.record({
    kind: "upstream_error",
    requestId: "req-error",
    toolName: TOOL,
    code: "resource_exhausted",
    timestamp: at(7),
  });
  // The factory's `deny()` writes this on every refusing path, so a real error is always followed
  // by one. A seed without it would let the loader look right while hiding every error code.
  await sink.record({
    kind: "deny_response",
    requestId: "req-error",
    toolName: TOOL,
    timestamp: new Date(Date.UTC(2026, 10, 25, 10, 0, 7, 500)),
  });

  // No outcome row: the call is in flight, or its sink write has not landed.
  await sink.record({
    kind: "authorize",
    requestId: "req-pending",
    toolName: TOOL,
    decision: "allow",
    reasons: ["permit-0001"],
    agentId: AGENT,
    timestamp: at(8),
  });

  // Written out of order: a sink that committed late put the refusal before its own decision.
  await sink.record({
    kind: "deny_response",
    requestId: "req-late",
    toolName: TOOL,
    timestamp: at(9),
  });
  await sink.record({
    kind: "authorize",
    requestId: "req-late",
    toolName: TOOL,
    decision: "deny",
    reasons: ["forbid-0001"],
    agentId: AGENT,
    timestamp: at(10),
  });

  // Ran and was then refused: the tool executed and the client got nothing.
  await sink.record({
    kind: "authorize",
    requestId: "req-both",
    toolName: TOOL,
    decision: "allow",
    reasons: ["permit-0001"],
    agentId: AGENT,
    timestamp: at(11),
  });
  await sink.record({
    kind: "upstream_ok",
    requestId: "req-both",
    toolName: TOOL,
    timestamp: at(12),
  });
  await sink.record({
    kind: "deny_response",
    requestId: "req-both",
    toolName: TOOL,
    timestamp: at(13),
  });

  // A forged or expired token: identity refused and the policy was never consulted, so there is
  // no `authorize` row at all. This is the traffic a screen reading only `authorize` would hide.
  await sink.record({
    kind: "upstream_error",
    requestId: "req-forged",
    toolName: TOOL,
    code: "principal_resolve_failed",
    timestamp: at(14),
  });
  await sink.record({
    kind: "deny_response",
    requestId: "req-forged",
    toolName: TOOL,
    timestamp: at(15),
  });
}

/** Narrowed, so a test that means to read a decision cannot silently read an undecided row. */
function decided(
  rows: readonly DecisionRow[],
  requestId: string,
): Extract<DecisionRow, { kind: "decided" }> {
  const row = rows.find((candidate) => candidate.requestId === requestId);
  if (row === undefined || row.kind !== "decided") {
    throw new Error(`no decided row for ${requestId}`);
  }
  return row;
}

function backend() {
  return createBackend({ database: { kind: "present", value: url ?? "" } });
}

describe("the decisions loader over a real chain", () => {
  it("reads every agent call newest first, with the outcome of each", async () => {
    const loaded = await backend().decisions();
    expect(loaded.source).toBe("live");
    if (loaded.source !== "live") {
      return;
    }
    expect(loaded.data.rows.map((row) => row.requestId)).toEqual([
      "req-forged",
      "req-both",
      "req-late",
      "req-pending",
      "req-error",
      "req-deny",
      "req-allow",
    ]);
    const byId = new Map(loaded.data.rows.map((row) => [row.requestId, row]));
    expect(byId.get("req-allow")?.outcome).toEqual({ kind: "ok" });
    expect(byId.get("req-deny")?.outcome).toEqual({ kind: "denied" });
    expect(byId.get("req-error")?.outcome).toEqual({
      kind: "error",
      code: "resource_exhausted",
    });
    expect(byId.get("req-pending")?.outcome).toEqual({ kind: "pending" });
    expect(byId.get("req-both")?.outcome).toEqual({ kind: "ran_then_denied" });
    expect(byId.get("req-late")?.outcome).toEqual({ kind: "denied" });
  }, 30_000);

  it("marks a call whose rows arrived out of order, and only that one", async () => {
    const loaded = await backend().decisions();
    if (loaded.source !== "live") {
      throw new Error(loaded.source);
    }
    const byId = new Map(loaded.data.rows.map((row) => [row.requestId, row]));
    expect(byId.get("req-late")?.outOfOrder).toBe(true);
    expect(byId.get("req-allow")?.outOfOrder).toBe(false);
    expect(byId.get("req-both")?.outOfOrder).toBe(false);
  }, 30_000);

  it("shows a call identity refused, which has no decision of its own", async () => {
    const loaded = await backend().decisions();
    if (loaded.source !== "live") {
      throw new Error(loaded.source);
    }
    const forged = loaded.data.rows.find((row) => row.requestId === "req-forged");
    expect(forged?.kind).toBe("undecided");
    expect(forged?.outcome).toEqual({ kind: "error", code: "principal_resolve_failed" });
    // The chain carries no agent for one of these, and the row claims none.
    expect(forged === undefined ? true : "agentId" in forged).toBe(false);
  }, 30_000);

  it("carries who asked, for whom, and what the policy answered", async () => {
    const loaded = await backend().decisions();
    if (loaded.source !== "live") {
      throw new Error(loaded.source);
    }
    const allowed = decided(loaded.data.rows, "req-allow");
    expect(allowed.agentId).toBe(AGENT);
    expect(allowed.onBehalfOf).toBe(USER);
    expect(allowed.toolName).toBe(TOOL);
    expect(allowed.decision).toBe("allow");
    expect(allowed.reasons).toEqual(["permit-0001"]);

    const refused = decided(loaded.data.rows, "req-deny");
    expect(refused.decision).toBe("deny");
    expect(refused.code).toBe("unknown_tool");
    // No user on that call, so the row names none rather than inventing one.
    expect(refused.onBehalfOf).toBeUndefined();
  }, 30_000);

  it("never reads an operator action as an agent's call", async () => {
    const loaded = await backend().decisions();
    if (loaded.source !== "live") {
      throw new Error(loaded.source);
    }
    // The operator event shares the chain and sits between two agent calls; it is not a request.
    expect(loaded.data.rows).toHaveLength(7);
    expect(JSON.stringify(loaded.data.rows)).not.toContain(OPERATOR);
    expect(loaded.data.unreadable).toBe(0);
  }, 30_000);

  it("holds its bound however many calls the chain carries", async () => {
    const sink = createPostgresAuditSink({ db: db(), timeoutMs: 5_000 });
    for (let index = 0; index < DECISIONS_LIMIT + 5; index += 1) {
      await sink.record({
        kind: "authorize",
        requestId: `req-bulk-${String(index)}`,
        toolName: TOOL,
        decision: "allow",
        reasons: ["permit-0001"],
        agentId: AGENT,
        timestamp: new Date(Date.UTC(2026, 10, 25, 11, 0, index)),
      });
    }
    const loaded = await backend().decisions();
    if (loaded.source !== "live") {
      throw new Error(loaded.source);
    }
    expect(loaded.data.rows).toHaveLength(DECISIONS_LIMIT);
    // Newest first, so the bulk calls crowd the earlier ones out rather than the reverse.
    expect(loaded.data.rows[0]?.requestId).toBe(`req-bulk-${String(DECISIONS_LIMIT + 4)}`);
  }, 60_000);

  it("read rows that belong to a chain which verifies", async () => {
    // Not a claim that reading writes nothing — the transaction is `read only`, so Postgres would
    // refuse a write and the assertion could not fail. What this proves is the other half: the
    // rows the screen renders are rows of a chain whose every hash checks out, so the screen is
    // not displaying a trail that has already been tampered with.
    const report = await verifyAuditChain({ db: db(), timeoutMs: 30_000 });
    expect(report.valid).toBe(true);
    expect(report.firstBreakAt).toBeUndefined();
    expect(report.head?.sequenceNumber).toBeGreaterThan(10n);
  }, 60_000);

  it("answers unavailable when the database refuses, never with sample calls", async () => {
    const target = new URL(url ?? "");
    target.pathname = "/cp_decisions_does_not_exist";
    const loaded = await createBackend({
      database: { kind: "present", value: target.toString() },
    }).decisions();
    expect(loaded).toEqual({ source: "unavailable", reason: "did_not_answer" });
  }, 30_000);
});

aroundAll((run) => inWorkspace("test-workspace", run));
