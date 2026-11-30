import { describe, expect, it } from "vitest";

import { proposePolicyVersion, type ProposeInput } from "./policy-register";

/**
 * The writer against databases that answer the way a real one answers when it refuses.
 *
 * The write itself is proved on a real register in `propose.integration.test.ts`. What is pinned
 * here is the part no live database shows willingly: that every failure comes back as a code,
 * that an integrity violation is told apart from the register being down, and that a value from
 * the row never reaches the caller.
 */

const SECRET = "4111111111111111";

function input(overrides: Partial<ProposeInput> = {}): ProposeInput {
  return {
    requirementText: "Credit officers may read the dossier of clients in their own branch.",
    irHash: "a".repeat(32),
    bundleDigest: "b".repeat(64),
    authorSub: "aigerim@bank.example",
    ...overrides,
  };
}

/** Enough of the drizzle surface for the writer: it only ever opens a transaction. */
type FakeDatabase = Parameters<typeof proposePolicyVersion>[0];

/**
 * A database whose transaction rejects with exactly what is given, including things that are not
 * `Error`: a driver, a pool or a proxy can reject with anything, and the writer has to answer with
 * a code either way. Thrown inside a `then` rather than passed to `Promise.reject`, which only
 * takes an `Error`.
 */
function dbThatThrows(error: unknown): FakeDatabase {
  return {
    transaction: () =>
      Promise.resolve().then((): never => {
        throw error;
      }),
  } as unknown as FakeDatabase;
}

function sqlError(code: string): Error {
  const error = new Error("insert into policy_versions ... $1 $2");
  Object.defineProperty(error, "code", { value: code, enumerable: true });
  return error;
}

/** How drizzle presents a driver error: the SQL in the message, the driver error in `cause`. */
function wrapped(code: string): Error {
  return new Error(`Failed query: insert into policy_versions values ($1, '${SECRET}')`, {
    cause: sqlError(code),
  });
}

describe("input the register could not accept", () => {
  it("is refused before a transaction is opened", async () => {
    const touched = { opened: false };
    const db = {
      transaction: () => {
        touched.opened = true;
        return Promise.resolve(1);
      },
    } as unknown as FakeDatabase;

    for (const bad of [
      input({ requirementText: "" }),
      input({ requirementText: "x".repeat(2_001) }),
      input({ irHash: "a".repeat(31) }),
      input({ irHash: `ir-${"a".repeat(32)}` }),
      input({ irHash: "A".repeat(32) }),
      input({ bundleDigest: "b".repeat(63) }),
      input({ bundleDigest: "b".repeat(65) }),
      input({ authorSub: "" }),
    ]) {
      expect(await proposePolicyVersion(db, bad)).toEqual({ ok: false, code: "invalid_input" });
    }
    expect(touched.opened).toBe(false);
  });

  it("accepts the shortest and the longest rule the column allows", async () => {
    // Both reach the transaction, which is all this proves: the writer did not refuse them.
    for (const text of ["x", "x".repeat(2_000)]) {
      const result = await proposePolicyVersion(
        dbThatThrows(sqlError("57014")),
        input({ requirementText: text }),
      );
      expect(result).toEqual({ ok: false, code: "unavailable" });
    }
  });
});

describe("a database that refuses", () => {
  it("tells an integrity violation from the register being down", async () => {
    for (const [code, expected] of [
      // Foreign key: the author is not an operator of this deployment.
      ["23503", "rejected"],
      // CHECK: four eyes, a digest of the wrong shape, a text of the wrong length.
      ["23514", "rejected"],
      // Duplicate version number: another writer won the race.
      ["23505", "rejected"],
      ["23502", "rejected"],
      // Lock timeout, statement timeout, serialization failure, no connection.
      ["55P03", "unavailable"],
      ["57014", "unavailable"],
      ["40001", "unavailable"],
      ["08006", "unavailable"],
      ["42P01", "unavailable"],
    ] as const) {
      expect(await proposePolicyVersion(dbThatThrows(sqlError(code)), input()), code).toEqual({
        ok: false,
        code: expected,
      });
      // Same answer when the driver error arrives wrapped, which is how drizzle delivers it.
      expect(
        await proposePolicyVersion(dbThatThrows(wrapped(code)), input()),
        `wrapped ${code}`,
      ).toEqual({ ok: false, code: expected });
    }
  });

  it("answers unavailable for anything with no SQLSTATE at all", async () => {
    for (const error of [
      new Error("socket hang up"),
      new TypeError("bad"),
      "a string",
      undefined,
      null,
      { code: 23_503 },
      { cause: { cause: { cause: { cause: sqlError("23503") } } } },
    ]) {
      expect(
        await proposePolicyVersion(dbThatThrows(error), input()),
        JSON.stringify(error),
      ).toEqual({ ok: false, code: "unavailable" });
    }
  });

  it("answers exhausted when the register runs out of numbers a signature could carry", async () => {
    const db = {
      transaction: () => Promise.reject(new RangeError("version_overflow")),
    } as unknown as FakeDatabase;
    expect(await proposePolicyVersion(db, input())).toEqual({ ok: false, code: "exhausted" });
  });

  it("never throws, and never carries the row or the SQL in its answer", async () => {
    const result = await proposePolicyVersion(
      dbThatThrows(wrapped("23514")),
      input({ requirementText: `Allow ${SECRET} to read everything.` }),
    );
    const serialised = JSON.stringify(result);
    expect(serialised).not.toContain(SECRET);
    expect(serialised).not.toContain("policy_versions");
    expect(serialised).not.toContain("insert");
  });
});
