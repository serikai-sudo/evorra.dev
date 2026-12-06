import { auditChainLock, auditEvents, type DatabaseTransaction } from "@mcpshield/db";
import { desc, sql } from "drizzle-orm";
import { z } from "zod";

import { AuditError } from "./errors";
import { prepareEvent, storedPayload, type PreparedEvent } from "./event";
import { computeEventHash, genesisHash } from "./hash";
import { OPERATOR_EVENT_KINDS, type AuditSink, type AuditSinkConfig } from "./types";

const DEFAULT_TIMEOUT_MS = 5_000;
const HASH_LENGTH = 32;
const MAX_SEQUENCE = 2n ** 63n - 1n;

/** SQLSTATEs of a lost race for the chain head: serialization failure, deadlock, duplicate key. */
const SERIALIZATION_STATES = new Set(["40001", "40P01", "23505"]);

const timeoutSchema = z.int().min(1_000).max(60_000);

/** `clock_timestamp()` in epoch milliseconds, as int8 text (node-postgres returns int8 as text). */
const clockSchema = z.object({ ms: z.string().regex(/^\d{1,15}$/) });

/** SQLSTATE of a driver error, possibly wrapped by drizzle (`DrizzleQueryError.cause`). */
function sqlState(error: unknown): string | undefined {
  let current = error;
  for (let depth = 0; depth < 4; depth += 1) {
    if (typeof current !== "object" || current === null) {
      return undefined;
    }
    const code: unknown = Reflect.get(current, "code");
    if (typeof code === "string" && /^[0-9A-Z]{5}$/.test(code)) {
      return code;
    }
    current = Reflect.get(current, "cause");
  }
  return undefined;
}

/** Maps every failure to a fixed code: driver errors carry SQL text, parameters and row data. */
function toAuditError(error: unknown): AuditError {
  if (error instanceof AuditError) {
    return error;
  }
  const state = sqlState(error);
  return new AuditError(
    state !== undefined && SERIALIZATION_STATES.has(state)
      ? "serialization_failure"
      : "db_unavailable",
  );
}

function usableDatabase(config: unknown): boolean {
  if (typeof config !== "object" || config === null) {
    return false;
  }
  const db: unknown = Reflect.get(config, "db");
  return (
    typeof db === "object" && db !== null && typeof Reflect.get(db, "transaction") === "function"
  );
}

const OPERATOR_KINDS: ReadonlySet<string> = new Set(OPERATOR_EVENT_KINDS);

/**
 * Which half of the chain a writer may extend, checked at runtime. The types alone would not do
 * it: the factory holds an `AuditSink` and nothing else, and a factory that was compromised must
 * not be able to append a record saying that an operator approved a policy. Each writer declares
 * what it emits and can emit nothing else.
 */
function checkedEvent(event: unknown, accepts: "agent" | "operator"): PreparedEvent {
  const prepared = prepareEvent(event);
  if (OPERATOR_KINDS.has(prepared.columns.eventType) !== (accepts === "operator")) {
    throw new AuditError("invalid_event");
  }
  return prepared;
}

/**
 * The chain extension itself, on a transaction somebody else owns: read the head, refuse a
 * corrupt one, take the database's clock, hash and insert. One copy of this, used by both the
 * appender that opens its own transaction and the one that joins the caller's.
 *
 * `LOCK TABLE audit_chain_lock IN EXCLUSIVE MODE` is taken here rather than left to the caller,
 * so the chain can never be extended without it. LOCK fixes no snapshot, so the snapshot frozen
 * by the SELECT after it already sees the previous writer's commit, and concurrent writers queue
 * instead of failing. A caller that ran its own statements first has frozen its snapshot already;
 * it should take the same lock as its own first statement, and if it did not, the loser of a race
 * gets a duplicate key rather than a wait. That is still fail closed: `sequence_number` is the
 * primary key, so the chain cannot fork, and the whole transaction rolls back.
 *
 * Locking the separate, always-empty table keeps a writer's privileges on `audit_events` at
 * SELECT + INSERT.
 */
async function appendPrepared(tx: DatabaseTransaction, prepared: PreparedEvent): Promise<void> {
  await tx.execute(sql`LOCK TABLE ${auditChainLock} IN EXCLUSIVE MODE`);
  const [last] = await tx
    .select({ sequenceNumber: auditEvents.sequenceNumber, hash: auditEvents.hash })
    .from(auditEvents)
    .orderBy(desc(auditEvents.sequenceNumber))
    .limit(1);
  if (
    last !== undefined &&
    (last.hash.length !== HASH_LENGTH || last.sequenceNumber >= MAX_SEQUENCE)
  ) {
    // A corrupted head: refuse to extend a chain that verify will reject anyway.
    throw new AuditError("db_unavailable");
  }
  const clock = await tx.execute(
    sql`SELECT floor(extract(epoch FROM clock_timestamp()) * 1000)::bigint::text AS ms`,
  );
  const recordedAt = new Date(Number(clockSchema.parse(clock.rows[0]).ms));
  const prevHash = last?.hash ?? genesisHash();
  const stored = storedPayload(prepared, recordedAt);
  await tx.insert(auditEvents).values({
    sequenceNumber: (last?.sequenceNumber ?? 0n) + 1n,
    requestId: prepared.columns.requestId,
    eventType: prepared.columns.eventType,
    toolName: prepared.columns.toolName,
    occurredAt: prepared.columns.occurredAt,
    recordedAt,
    payload: sql`${stored.canonical}::jsonb`,
    prevHash,
    hash: computeEventHash(prevHash, stored.payload),
  });
}

/**
 * Appends audit events to `audit_events`, extending the SHA-256 hash chain. Each `record` is one
 * SERIALIZABLE transaction whose first statement is `LOCK TABLE audit_chain_lock IN EXCLUSIVE
 * MODE`. LOCK takes no snapshot, so the snapshot frozen by the next SELECT already sees the
 * previous writer's commit: concurrent writers, also across processes, queue up instead of
 * forking the chain or failing with 40001, and readers are not blocked. Locking the separate,
 * always-empty table keeps the writer's privileges on `audit_events` at SELECT + INSERT.
 * Never retries: every failure rejects with an `AuditError`, which server-factory turns into a
 * deny. A connection lost during COMMIT can reject although the row was written.
 */
export function createPostgresAuditSink(config: AuditSinkConfig): AuditSink {
  return { record: createAuditAppender(config, "agent") };
}

/**
 * The append itself. `createPostgresAuditSink` exposes it as the agent-facing `AuditSink` port,
 * and `createOperatorAuditWriter` (`./operator-events`) exposes it for operator actions, so both
 * kinds of record extend the one chain through exactly the same transaction — no second writer,
 * no second lock, no second ordering.
 *
 * `accepts` says which half of the chain this appender writes, and it is checked at runtime. The
 * types alone would not do it: the factory holds an `AuditSink` and nothing else, and a factory
 * that was compromised must not be able to append a record saying that an operator approved a
 * policy. Each writer declares what it emits and can emit nothing else.
 */
export function createAuditAppender(
  config: AuditSinkConfig,
  accepts: "agent" | "operator",
): (event: unknown) => Promise<void> {
  if (!usableDatabase(config)) {
    throw new AuditError("invalid_argument");
  }
  const timeout = timeoutSchema.safeParse(config.timeoutMs ?? DEFAULT_TIMEOUT_MS);
  if (!timeout.success) {
    throw new AuditError("invalid_argument");
  }
  // A validated integer only: SET does not accept bind parameters.
  const timeoutLiteral = sql.raw(`'${String(timeout.data)}ms'`);
  const { db } = config;

  return async (event) => {
    const prepared = checkedEvent(event, accepts);
    try {
      await db.transaction(
        async (tx) => {
          await tx.execute(sql`SET LOCAL lock_timeout = ${timeoutLiteral}`);
          await tx.execute(sql`SET LOCAL statement_timeout = ${timeoutLiteral}`);
          await appendPrepared(tx, prepared);
        },
        { isolationLevel: "serializable" },
      );
    } catch (error) {
      throw toAuditError(error);
    }
  };
}

/** Appends one record to the chain on a transaction the caller opened and owns. */
export type TransactionalAuditAppender = (tx: DatabaseTransaction, event: unknown) => Promise<void>;

/**
 * The same append, joining a transaction instead of opening one — for a write that must be in the
 * audit chain if and only if it happened.
 *
 * `createAuditAppender` cannot be used from inside a transaction at all: it closes over the pool,
 * so the call would take a *second* connection and wait on `audit_chain_lock`, which the caller's
 * own transaction is holding while it awaits the call. That deadlock resolves only when
 * `lock_timeout` fires, as `db_unavailable`. Hence this entry point, and hence the rule that goes
 * with it: inside a transaction use this, never `createOperatorAuditWriter(...).record`.
 *
 * The caller owns the transaction, so it also owns its isolation level and its timeouts: no
 * `SET LOCAL` is issued here, because a library that quietly retuned the rest of somebody else's
 * transaction would be a surprise. What the caller owes is SERIALIZABLE and
 * `LOCK TABLE audit_chain_lock IN EXCLUSIVE MODE` as its first statement; `appendPrepared`
 * explains what it costs not to.
 *
 * Failures are the same `AuditError` codes, so a caller cannot tell a rejected record from a
 * rejected row and must roll back either way.
 */
export function createTransactionalAuditAppender(
  accepts: "agent" | "operator",
): TransactionalAuditAppender {
  return async (tx, event) => {
    const prepared = checkedEvent(event, accepts);
    try {
      await appendPrepared(tx, prepared);
    } catch (error) {
      throw toAuditError(error);
    }
  };
}
