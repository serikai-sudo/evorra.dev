import { drizzle, type NodePgDatabase } from "drizzle-orm/node-postgres";
import { Pool } from "pg";

import * as schema from "./schema";

export type Database = NodePgDatabase<typeof schema>;

/**
 * A transaction handle, as `db.transaction` hands one to its callback.
 *
 * Derived from `Database` rather than written out: drizzle names this type only inside its own
 * generics, and a hand-written alias would drift from the schema the first time a table is added.
 * It exists because a writer that has to extend the audit chain inside somebody else's
 * transaction must be able to name the thing it is handed; every other caller lets `tx` infer.
 */
export type DatabaseTransaction = Parameters<Parameters<Database["transaction"]>[0]>[0];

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
