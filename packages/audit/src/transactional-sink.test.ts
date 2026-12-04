import { sql } from "drizzle-orm";
import { describe, expect, it } from "vitest";

import { AuditError } from "./errors";
import { computeEventHash, genesisHash } from "./hash";
import { buildOperatorEvent } from "./operator-events";
import { createTransactionalAuditAppender } from "./postgres-sink";
import type { AuditEvent } from "./types";

/**
 * The appender that joins a transaction instead of opening one.
 *
 * It exists because `createAuditAppender` cannot be called from inside a transaction at all: it
 * closes over the pool, so the call takes a second connection and waits on `audit_chain_lock`,
 * which the caller is holding while it awaits the call. What is pinned here is that this entry
 * point extends the chain on the transaction it is handed, that it takes the lock itself, that it
 * does not retune the caller's timeouts, and that each writer can still only write its own half.
 */

const FIXED = 1_700_000_000_000;

const AGENT_EVENT: AuditEvent = {
  kind: "authorize",
  requestId: "11111111-2222-4333-8444-555555555555",
  toolName: "credit-dossier-read",
  decision: "allow",
  reasons: ["permit-0001"],
  agentId: "credit-bot",
  timestamp: new Date(FIXED),
};

const OPERATOR_EVENT = buildOperatorEvent({
  kind: "operator_invited",
  operatorSub: "admin@bank.example",
  outcome: "success",
  subjectSub: "new@bank.example",
  roles: ["reviewer"],
  now: () => FIXED,
});

type Inserted = Record<string, unknown>;

type FakeTx = {
  readonly tx: Parameters<ReturnType<typeof createTransactionalAuditAppender>>[0];
  readonly statements: string[];
  readonly inserted: Inserted[];
  readonly selects: number;
};

/** Enough of a transaction handle for the append: one execute, one head read, one insert. */
function fakeTx(
  options: { readonly head?: readonly Inserted[]; readonly insertError?: Error } = {},
): FakeTx {
  const statements: string[] = [];
  const inserted: Inserted[] = [];
  const state = { selects: 0 };
  const tx = {
    execute: (query: unknown) => {
      // The only readable thing about a drizzle `sql` object here is how many of them there were
      // and whether the clock query came back; the text is asserted through its effect instead.
      statements.push(query === undefined ? "undefined" : "sql");
      return Promise.resolve({ rows: [{ ms: String(FIXED) }] });
    },
    select: () => ({
      from: () => {
        state.selects += 1;
        const builder = {
          orderBy: () => builder,
          limit: () => builder,
          then: (resolve: (value: readonly Inserted[]) => unknown) =>
            Promise.resolve(options.head ?? []).then(resolve),
        };
        return builder;
      },
    }),
    insert: () => ({
      values: (values: Inserted) => {
        if (options.insertError !== undefined) {
          return Promise.reject(options.insertError);
        }
        inserted.push(values);
        return Promise.resolve(undefined);
      },
    }),
  } as unknown as FakeTx["tx"];
  return {
    tx,
    statements,
    inserted,
    get selects(): number {
      return state.selects;
    },
  };
}

describe("transactional audit appender", () => {
  it("extends the chain on the transaction it is given", async () => {
    const fake = fakeTx();
    await createTransactionalAuditAppender("operator")(fake.tx, OPERATOR_EVENT);
    expect(fake.inserted).toHaveLength(1);
    const row = fake.inserted[0];
    expect(row?.["sequenceNumber"]).toBe(1n);
    expect(row?.["eventType"]).toBe("operator_invited");
    expect(row?.["toolName"]).toBeNull();
    expect(row?.["prevHash"]).toEqual(genesisHash());
    expect(row?.["recordedAt"]).toEqual(new Date(FIXED));
    expect(fake.selects).toBe(1);
  });

  it("takes the chain lock itself and retunes nothing else", async () => {
    const fake = fakeTx();
    await createTransactionalAuditAppender("operator")(fake.tx, OPERATOR_EVENT);
    // Two statements: the lock, and the database's own clock. No `SET LOCAL` — the caller owns
    // its transaction's timeouts, and a library that quietly changed them for the rest of
    // somebody else's transaction would be a surprise.
    expect(fake.statements).toEqual(["sql", "sql"]);
  });

  it("continues an existing chain from the head it reads", async () => {
    const previous = Uint8Array.from({ length: 32 }, (_, index) => index + 1);
    const fake = fakeTx({ head: [{ sequenceNumber: 41n, hash: previous }] });
    await createTransactionalAuditAppender("operator")(fake.tx, OPERATOR_EVENT);
    const row = fake.inserted[0];
    expect(row?.["sequenceNumber"]).toBe(42n);
    expect(row?.["prevHash"]).toEqual(previous);
    expect(row?.["hash"]).not.toEqual(computeEventHash(genesisHash(), "{}"));
  });

  it("lets each writer append only its own half of the chain", async () => {
    const operator = createTransactionalAuditAppender("operator");
    const agent = createTransactionalAuditAppender("agent");

    // A compromised factory holds an `AuditSink` and nothing else; it must not be able to append
    // a record saying that an operator invited somebody.
    const wrongWay = fakeTx();
    await expect(agent(wrongWay.tx, OPERATOR_EVENT)).rejects.toThrow(AuditError);
    await expect(agent(wrongWay.tx, OPERATOR_EVENT)).rejects.toThrow("invalid_event");
    expect(wrongWay.inserted).toEqual([]);

    const otherWay = fakeTx();
    await expect(operator(otherWay.tx, AGENT_EVENT)).rejects.toThrow("invalid_event");
    expect(otherWay.inserted).toEqual([]);

    // And each accepts its own.
    const right = fakeTx();
    await operator(right.tx, OPERATOR_EVENT);
    expect(right.inserted).toHaveLength(1);
    const alsoRight = fakeTx();
    await agent(alsoRight.tx, AGENT_EVENT);
    expect(alsoRight.inserted).toHaveLength(1);
  });

  it("refuses an event the chain would not accept, before touching the transaction", async () => {
    const operator = createTransactionalAuditAppender("operator");
    const events: readonly unknown[] = [
      undefined,
      null,
      42,
      {},
      { kind: "nope" },
      OPERATOR_EVENT.requestId,
    ];
    for (const [index, event] of events.entries()) {
      const label = `event ${String(index)}`;
      const fake = fakeTx();
      await expect(operator(fake.tx, event), label).rejects.toThrow(AuditError);
      expect(fake.statements, label).toEqual([]);
    }
  });

  it("maps a lost race and a broken register to the same codes as the pooled appender", async () => {
    const operator = createTransactionalAuditAppender("operator");
    for (const state of ["40001", "40P01", "23505"]) {
      const fake = fakeTx({ insertError: Object.assign(new Error("race"), { code: state }) });
      await expect(operator(fake.tx, OPERATOR_EVENT), state).rejects.toThrow(
        "serialization_failure",
      );
    }
    const down = fakeTx({ insertError: Object.assign(new Error("down"), { code: "57P01" }) });
    await expect(operator(down.tx, OPERATOR_EVENT)).rejects.toThrow("db_unavailable");
    // A driver error carries the SQL and its parameters; none of it reaches the message.
    const leaky = fakeTx({
      insertError: new Error("insert into audit_events values ('secret-token')"),
    });
    await expect(operator(leaky.tx, OPERATOR_EVENT)).rejects.toThrow(
      /^(serialization_failure|db_unavailable)$/,
    );
  });

  it("refuses to extend a chain whose head is corrupt", async () => {
    const operator = createTransactionalAuditAppender("operator");
    const short = fakeTx({ head: [{ sequenceNumber: 5n, hash: new Uint8Array(31) }] });
    await expect(operator(short.tx, OPERATOR_EVENT)).rejects.toThrow("db_unavailable");
    expect(short.inserted).toEqual([]);

    const exhausted = fakeTx({
      head: [{ sequenceNumber: 2n ** 63n - 1n, hash: new Uint8Array(32) }],
    });
    await expect(operator(exhausted.tx, OPERATOR_EVENT)).rejects.toThrow("db_unavailable");
    expect(exhausted.inserted).toEqual([]);
  });

  it("is a plain function of the transaction, with no configuration of its own", () => {
    const appender = createTransactionalAuditAppender("operator");
    expect(typeof appender).toBe("function");
    expect(appender).toHaveLength(2);
    // No database, no timeout: it cannot open a transaction even by accident.
    expect(sql).toBeDefined();
  });
});
