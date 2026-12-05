import { auditChainLock, type DatabaseTransaction } from "@mcpshield/db";
import { sql } from "drizzle-orm";

/**
 * What every transaction that appends to the audit chain owes before it reads anything.
 *
 * It lived in `./invite-link` while that module was the only writer of the account half of the
 * chain. `./team-register` is the second, and the decision this prologue encodes — which lock, in
 * which order, relative to the first SELECT — is exactly the kind that must not exist twice: two
 * copies that drift are two different serialisation guarantees, and only one of them is the one
 * the chain was reasoned about under.
 *
 * `@mcpshield/audit`'s appender takes the lock itself, so a caller who forgets this still cannot
 * fork the chain — the sequence number is a primary key and the loser of the race gets a duplicate
 * key. What the caller would lose is liveness: its own snapshot would already be frozen, so it
 * would roll back rather than queue.
 */

/** Lock and statement timeout of a chain write, ms. They are rare and must not wait long. */
export const CHAIN_WRITE_TIMEOUT_MS = 5_000;

/** The largest instant a `Date` can hold, so a clock that overshoots it writes nothing. */
export const MAX_INSTANT = 8_640_000_000_000_000;

/** Timeouts are validated constants, not input: SET takes no bind parameters. */
export async function beginChainWrite(tx: DatabaseTransaction): Promise<void> {
  const timeout = sql.raw(`'${String(CHAIN_WRITE_TIMEOUT_MS)}ms'`);
  await tx.execute(sql`SET LOCAL lock_timeout = ${timeout}`);
  await tx.execute(sql`SET LOCAL statement_timeout = ${timeout}`);
  // First, before any SELECT freezes this transaction's snapshot: writers then queue for the
  // chain head instead of one of them losing the race and rolling back.
  await tx.execute(sql`LOCK TABLE ${auditChainLock} IN EXCLUSIVE MODE`);
}

/** An instant this console could have produced. A clock that is not one writes nothing. */
export function instantOf(clock: () => number): number | undefined {
  let value: number;
  try {
    value = clock();
  } catch {
    return undefined;
  }
  return Number.isSafeInteger(value) && value > 0 && value <= MAX_INSTANT ? value : undefined;
}
