import { fileURLToPath } from "node:url";

import {
  createDatabase,
  readDatabaseEnv,
  type Database,
  type DatabaseTransaction,
} from "@mcpshield/db";
import { sql } from "drizzle-orm";
import { migrate } from "drizzle-orm/node-postgres/migrator";
import { vi } from "vitest";

/**
 * The two harnesses a collector suite in this package needs: a fake transaction for the unit tests
 * and a throwaway database for the integration ones.
 *
 * Both were written inside `kz-bvu-registry.test.ts` and `kz-bvu-registry.integration.test.ts` when
 * there was one collector, and neither has anything collector-specific in it. They live here now so
 * that the second collector reuses them instead of carrying a third and fourth copy. The kz-bvu
 * suites still hold their own inline copies: the step that added this file was not allowed to edit
 * them, and deleting those copies belongs to the step that is. Until then the duplication is real
 * and this is the copy a further collector should import.
 *
 * Nothing here is exported from `index.ts`. `captureStderr` reaches for `vi`, and vitest is a
 * devDependency — a test harness on the package's public surface would be a runtime dependency on a
 * test runner.
 */

// ---------------------------------------------------------------------------------------------
// Unit: enough of drizzle for one collector
// ---------------------------------------------------------------------------------------------

export type Row = Record<string, unknown>;

/** One queued answer, labelled with the table it belongs to so a reordering cannot pass. */
export type Answer = { readonly table: string; readonly rows: readonly Row[] };

export type Fake = {
  readonly tx: DatabaseTransaction;
  /** Everything the collector was asked to do, in order. */
  readonly log: string[];
  /** The clauses each select carried, so dropping the row lock cannot pass unnoticed. */
  readonly modifiers: string[];
  readonly inserts: { readonly table: string; readonly values: Row }[];
};

/**
 * The SQL name of a drizzle table, read off drizzle's own symbol rather than restated.
 *
 * A harness that held its own copy of the table names would keep passing after a table was renamed,
 * which is the one thing it must not do.
 */
export function tableName(table: unknown): string {
  for (const symbol of Object.getOwnPropertySymbols(table)) {
    if (symbol.description?.includes("Name") === true) {
      const value: unknown = (table as Record<symbol, unknown>)[symbol];
      if (typeof value === "string") {
        return value;
      }
    }
  }
  throw new Error("not a table");
}

export function answer(table: unknown, rows: readonly Row[]): Answer {
  return { table: tableName(table), rows };
}

/**
 * A transaction that answers from a queue and records what it was asked.
 *
 * The cast on the way out is the repository's pattern for a fake transaction — `invite-link.test.ts`
 * and `role-change-register.test.ts` do the same — because drizzle's select builder is generic over
 * the field map and the dialect, and an honestly typed hand-written implementation of it is not
 * writable. It is also the reason the integration suites exist: nothing here proves the SQL, only
 * the order of the calls and the decisions between them.
 */
export function fakeTx(options: {
  readonly answers?: readonly Answer[];
  readonly failAt?: string;
  readonly error?: Error;
}): Fake {
  const queue = [...(options.answers ?? [])];
  const log: string[] = [];
  const modifiers: string[] = [];
  const inserts: { table: string; values: Row }[] = [];

  const take = (table: unknown): readonly Row[] => {
    const name = tableName(table);
    log.push(`select:${name}`);
    const next = queue.shift();
    if (next === undefined) {
      throw new Error(`unexpected select on ${name}`);
    }
    if (next.table !== name) {
      throw new Error(`expected select on ${next.table}, got ${name}`);
    }
    if (options.failAt === `select:${name}`) {
      throw options.error ?? new Error("select failed");
    }
    return next.rows;
  };

  const tx = {
    select: () => ({
      from: (table: unknown) => {
        const name = tableName(table);
        const rows = take(table);
        const builder = {
          where: () => builder,
          limit: (count: number) => {
            modifiers.push(`${name}:limit:${String(count)}`);
            return builder;
          },
          for: (strength: string) => {
            modifiers.push(`${name}:for:${strength}`);
            return builder;
          },
          then: (resolve: (value: readonly Row[]) => unknown) =>
            Promise.resolve(rows).then(resolve),
        };
        return builder;
      },
    }),
    insert: (table: unknown) => ({
      values: (values: Row) => {
        const name = tableName(table);
        log.push(`insert:${name}`);
        if (options.failAt === `insert:${name}`) {
          return Promise.reject(options.error ?? new Error("insert failed"));
        }
        inserts.push({ table: name, values });
        return Promise.resolve(undefined);
      },
    }),
  } as unknown as DatabaseTransaction;

  return { tx, log, modifiers, inserts };
}

/** An error shaped like the driver's: a SQLSTATE on `code`, which is what `sqlStateOf` reads. */
export function sqlError(code: string): Error {
  const error = new Error("query failed");
  return Object.assign(error, { code });
}

/**
 * Stubs stderr and collects what a collector wrote there.
 *
 * The caller restores it in `afterEach` with `vi.restoreAllMocks()` rather than at the end of each
 * test, so a failing assertion cannot leave the stream stubbed for the next one.
 */
export function captureStderr(): () => string[] {
  const lines: string[] = [];
  vi.spyOn(process.stderr, "write").mockImplementation((chunk) => {
    lines.push(typeof chunk === "string" ? chunk : Buffer.from(chunk).toString("utf8"));
    return true;
  });
  return () => [...lines];
}

// ---------------------------------------------------------------------------------------------
// Integration: a throwaway database with the real migrations applied
// ---------------------------------------------------------------------------------------------

/**
 * Modelled on `packages/audit/src/test-database.ts`, which is not exported from that package. One
 * difference on purpose: it does not read the repository-root `.env`. The guard on these suites is
 * `DATABASE_URL` in the environment, and a helper that loaded a file behind that guard's back would
 * make the guard say something untrue.
 */
const MIGRATIONS_FOLDER = fileURLToPath(new URL("../../db/migrations", import.meta.url));

export type TestDatabase = {
  readonly db: Database;
  run(statement: string): Promise<{ readonly rowCount: number | null; readonly rows: unknown[] }>;
  dispose(): Promise<void>;
};

let createdDatabases = 0;

function serverUrl(): string {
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

/**
 * A fresh database with migrations 0000 onwards applied, dropped by `dispose`.
 *
 * One per suite and never the configured database itself: the signal table is append-only, so a row
 * left behind would decide the next run's `already_active`. The role needs CREATEDB.
 */
export async function createAdmissionTestDatabase(label: string): Promise<TestDatabase> {
  createdDatabases += 1;
  const suffix = `${String(process.pid)}_${String(createdDatabases)}`;
  const name = `admission_it_${label.replaceAll(/[^a-z0-9]/g, "_")}_${suffix}`;
  await asAdmin(`CREATE DATABASE "${name}"`);
  const url = new URL(serverUrl());
  url.pathname = `/${name}`;
  const handle = createDatabase(url.toString());
  await migrate(handle.db, {
    migrationsFolder: MIGRATIONS_FOLDER,
    migrationsSchema: "drizzle",
    migrationsTable: "__drizzle_migrations",
  });
  return {
    db: handle.db,
    run: async (statement) => {
      const result = await handle.db.execute(sql.raw(statement));
      return { rowCount: result.rowCount, rows: result.rows };
    },
    dispose: async () => {
      await handle.close();
      await asAdmin(`DROP DATABASE IF EXISTS "${name}" WITH (FORCE)`);
    },
  };
}

/**
 * One field off a failed query, found through the wrapper.
 *
 * `DrizzleQueryError` puts the statement and its bound parameters in its own message and keeps the
 * driver's error as its `cause`, which is where the SQLSTATE and the violated constraint live — the
 * reason `sqlStateOf` in a collector walks the chain rather than reading `message`.
 */
export function driverField(error: unknown, field: string): unknown {
  for (let current: unknown = error, depth = 0; depth < 4; depth += 1) {
    if (typeof current !== "object" || current === null) {
      return undefined;
    }
    const value: unknown = Object.getOwnPropertyDescriptor(current, field)?.value;
    if (value !== undefined) {
      return value;
    }
    current = Object.getOwnPropertyDescriptor(current, "cause")?.value;
  }
  return undefined;
}

/** A well-formed `app_` id from a short tag, so a test names its application readably. */
export function applicationId(tag: string): string {
  return `app_${tag.padEnd(22, "A").slice(0, 22)}`;
}

/** A well-formed `sig_` id from a short tag. */
export function signalId(tag: string): string {
  return `sig_${tag.padEnd(22, "A").slice(0, 22)}`;
}
