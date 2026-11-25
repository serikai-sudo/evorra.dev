import { drizzle, type NodePgDatabase } from "drizzle-orm/node-postgres";
import { Pool } from "pg";

import * as schema from "./schema";

export type Database = NodePgDatabase<typeof schema>;

export type DatabaseHandle = {
  readonly db: Database;
  readonly close: () => Promise<void>;
};

/** Creates a pooled Drizzle client. The caller owns the lifecycle and must call close(). */
export function createDatabase(databaseUrl: string): DatabaseHandle {
  const pool = new Pool({ connectionString: databaseUrl });
  // An idle client that loses its connection (database restart, network drop) makes the pool
  // emit `error`; without a listener Node turns it into an uncaught exception and the whole
  // process exits. The pool has already discarded that client, and the next query either
  // reconnects or fails, and its caller reports the failure. Nothing is swallowed silently
  // that a query would otherwise see; the message is not logged (it can carry connection
  // details).
  pool.on("error", () => undefined);
  return {
    db: drizzle(pool, { schema }),
    close: () => pool.end(),
  };
}
