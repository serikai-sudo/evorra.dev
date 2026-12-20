import { sql } from "drizzle-orm";
import { drizzle, type NodePgDatabase } from "drizzle-orm/node-postgres";
import { Pool, type QueryConfig } from "pg";

import * as schema from "./schema";
import { slugSchema } from "./slug";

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
  readonly identity: Database;
  /**
   * Admission decisions (0014): every transaction runs as `evorra_admission`, which reaches the
   * tenant application register and its signals and nothing a tenant or the sign-in path owns.
   */
  readonly admission: Database;
  /**
   * Public intake (0016): every transaction runs as `evorra_intake`, which may INSERT the ten
   * columns of an undecided application and nothing else — no read, no decision, no rewrite.
   */
  readonly intake: Database;
  /**
   * Public status (0018): every transaction runs as `evorra_status`, which may SELECT the eight
   * columns a status page shows and nothing else, in this table or any other.
   */
  readonly status: Database;
  /**
   * First administrator (0020): every transaction starts as `evorra_founder`, which reaches no
   * table and may only call the two functions that answer and fill the founder seat.
   */
  readonly founder: Database;
  readonly close: () => Promise<void>;
  readonly forWorkspace: (workspaceId: string) => Database;
};

/** Creates a pooled Drizzle client. The caller owns the lifecycle and must call close(). */
export function createDatabase(databaseUrl: string, workspaceId?: string): DatabaseHandle {
  const pool = new Pool({ connectionString: databaseUrl });
  // An idle client that loses its connection (database restart, network drop) makes the pool
  // emit `error`; without a listener Node turns it into an uncaught exception and the whole
  // process exits. The pool has already discarded that client, and the next query either
  // reconnects or fails, and its caller reports the failure. Nothing is swallowed silently
  // that a query would otherwise see; the message is not logged (it can carry connection
  // details).
  pool.on("error", () => undefined);
  const platform = drizzle(pool, { schema });
  const forWorkspace = (id: string) => scopedDatabase(pool, platform, workspaceSettings(id));
  return {
    db: workspaceId === undefined ? platform : forWorkspace(workspaceId),
    identity: scopedDatabase(pool, platform, "SET LOCAL ROLE evorra_identity"),
    admission: scopedDatabase(pool, platform, "SET LOCAL ROLE evorra_admission"),
    intake: scopedDatabase(pool, platform, "SET LOCAL ROLE evorra_intake"),
    status: scopedDatabase(pool, platform, "SET LOCAL ROLE evorra_status"),
    founder: scopedDatabase(pool, platform, "SET LOCAL ROLE evorra_founder"),
    forWorkspace,
    close: () => pool.end(),
  };
}

function scopedDatabase(pool: Pool, platform: Database, scope: string): Database {
  async function query(config: QueryConfig, values: unknown[]) {
    const client = await pool.connect();
    let discard = false;
    try {
      await client.query(`BEGIN; ${scope}`);
      const result = await client.query(config, values);
      await client.query("COMMIT");
      return result;
    } catch (error) {
      try {
        await client.query("ROLLBACK");
      } catch {
        discard = true;
      }
      throw error;
    } finally {
      client.release(discard);
    }
  }

  const scoped = drizzle({
    client: new Proxy(pool, {
      get(_target, key) {
        if (key === "query") return query;
        throw new Error("Scoped database connections use the transaction API");
      },
    }),
    schema,
  });
  scoped.transaction = (run, config) =>
    platform.transaction(async (tx) => {
      await tx.execute(sql.raw(scope));
      return run(tx);
    }, config);
  return scoped;
}

function workspaceSettings(workspaceId: string): string {
  const slug = slugSchema.parse(workspaceId);
  return `SET LOCAL ROLE evorra_workspace; SET LOCAL evorra.workspace_id = '${slug}'`;
}
