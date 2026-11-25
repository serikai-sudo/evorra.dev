import { existsSync } from "node:fs";
import { fileURLToPath } from "node:url";

import { createDatabase, readDatabaseEnv, type Database } from "@mcpshield/db";
import { sql } from "drizzle-orm";
import { migrate } from "drizzle-orm/node-postgres/migrator";

/**
 * Integration-test helper (not exported): every test gets a throwaway database, migrated with
 * the real migrations of @mcpshield/db and dropped afterwards. The audit table is append-only,
 * so tampering experiments must never share a database. The server comes from DATABASE_URL
 * (repo-root .env, like drizzle.config.ts); the role needs CREATEDB.
 */

const ROOT_ENV_FILE = fileURLToPath(new URL("../../../.env", import.meta.url));
const MIGRATIONS_FOLDER = fileURLToPath(new URL("../../db/migrations", import.meta.url));

let created = 0;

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

export type TestDatabase = {
  readonly db: Database;
  /** Connection string of this database, for extra pools (e.g. a second "process"). */
  readonly url: string;
  /** Raw SQL, for tampering experiments and checks the sink must not perform. */
  run(statement: string): Promise<{ readonly rowCount: number | null; readonly rows: unknown[] }>;
  dispose(): Promise<void>;
};

export async function createTestDatabase(label: string): Promise<TestDatabase> {
  created += 1;
  const name = `audit_it_${label.replaceAll(/[^a-z0-9]/g, "_")}_${String(process.pid)}_${String(created)}`;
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
    url: url.toString(),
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
